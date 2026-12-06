package tun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
)

const bootstrapHost = "cloudflare-dns.com"

var publicDNSUpstreams = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("2606:4700:4700::1111"),
}

func BootstrapEndpoint(network PhysicalNetwork, uid uint32) Endpoint {
	address := publicDNSUpstreams[0]
	if !network.IPv4 && network.IPv6 {
		address = publicDNSUpstreams[1]
	}
	return Endpoint{Address: netip.AddrPortFrom(address, 443), UID: uid}
}

// ResolveNode performs A/AAAA resolution using only the narrow PF exception
// dedicated to node lookup. Installation must allocate this UID separately
// from the login user and the identity running Xray.
func ResolveNode(ctx context.Context, network PhysicalNetwork, hostname string, uid, gid uint32) ([]netip.Addr, error) {
	if !validHost(hostname) || !physicalName.MatchString(network.Name) || uid < 100 || gid == 0 {
		return nil, errors.New("invalid node resolver request or dedicated resolver identity")
	}
	if address, err := netip.ParseAddr(hostname); err == nil {
		address = address.Unmap()
		if bootstrapAddressAllowed(address, network) {
			return []netip.Addr{address}, nil
		}
		return nil, errors.New("the specified node IP cannot be reached on the current interface")
	}
	endpoint := BootstrapEndpoint(network, uid)
	var addresses []netip.Addr
	for _, family := range []struct {
		available bool
		queryType int
	}{{network.IPv4, 1}, {network.IPv6, 28}} {
		if !family.available {
			continue
		}
		resolved, err := resolveNodeFamily(ctx, network.Name, hostname, endpoint, gid, family.queryType)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			for _, ip := range resolved {
				if bootstrapAddressAllowed(ip, network) {
					addresses = append(addresses, ip)
				}
			}
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("the bootstrap resolver did not return a usable VMess node address")
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), nil
}

func bootstrapAddressAllowed(address netip.Addr, network PhysicalNetwork) bool {
	return address.IsValid() && address.Zone() == "" && !address.IsLoopback() &&
		!address.IsUnspecified() && !address.IsMulticast() && !address.IsLinkLocalUnicast() &&
		((network.IPv4 && address.Is4()) || (network.IPv6 && address.Is6() && !address.Is4In6()))
}

func resolveNodeFamily(ctx context.Context, interfaceName, hostname string, endpoint Endpoint, gid uint32, queryType int) ([]netip.Addr, error) {
	values := url.Values{"name": {hostname}, "type": {fmt.Sprint(queryType)}}
	address := endpoint.Address.Addr().String()
	if endpoint.Address.Addr().Is6() {
		address = "[" + address + "]"
	}
	command := exec.CommandContext(ctx, "/usr/bin/curl",
		"--disable", "--silent", "--show-error", "--fail", "--proto", "=https",
		"--proxy", "", "--interface", "if!"+interfaceName,
		"--connect-timeout", "3", "--max-time", "5", "--max-filesize", "32768",
		"--resolve", bootstrapHost+":443:"+address, "--header", "Accept: application/dns-json",
		"https://"+bootstrapHost+"/dns-query?"+values.Encode(),
	)
	command.Env = []string{"HOME=/var/empty", "PATH=/usr/bin:/bin"}
	command.Dir = "/var/empty"
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: endpoint.UID, Gid: gid}}
	if os.Geteuid() != 0 {
		return nil, errors.New("the node resolver must be started by the privileged service")
	}
	data, err := command.Output()
	if err != nil || len(data) > 32768 {
		return nil, errors.New("node bootstrap request failed")
	}
	return decodeBootstrapReply(data, hostname, queryType)
}

type dnsRecord struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	Data string `json:"data"`
}

func decodeBootstrapReply(data []byte, hostname string, queryType int) ([]netip.Addr, error) {
	var reply struct {
		Status   *int
		TC       bool
		Question []dnsRecord
		Answer   []dnsRecord
	}
	if err := json.Unmarshal(data, &reply); err != nil || reply.Status == nil || *reply.Status != 0 || reply.TC ||
		len(reply.Question) != 1 || reply.Question[0].Type != queryType || dnsName(reply.Question[0].Name) != dnsName(hostname) {
		return nil, errors.New("invalid response to the node DNS query")
	}
	// Follow aliases only from the original question. Addresses included for
	// unrelated names cannot be used to open a PF exception.
	current := dnsName(hostname)
	seen := make(map[string]bool, len(reply.Answer))
	for !seen[current] {
		seen[current] = true
		target := ""
		var addresses []netip.Addr
		for _, record := range reply.Answer {
			if dnsName(record.Name) != current {
				continue
			}
			if record.Type == 5 && validHost(record.Data) {
				alias := dnsName(record.Data)
				if target != "" && target != alias {
					return nil, errors.New("inconsistent aliases in the node DNS reply")
				}
				target = alias
			}
			if record.Type == queryType {
				ip, err := netip.ParseAddr(record.Data)
				if err == nil && ((queryType == 1 && ip.Is4()) || (queryType == 28 && ip.Is6() && !ip.Is4In6())) {
					addresses = append(addresses, ip)
				}
			}
		}
		if target == "" {
			return addresses, nil
		}
		if len(addresses) > 0 {
			return nil, errors.New("conflicting address and alias records in the node DNS reply")
		}
		current = target
	}
	return nil, errors.New("loop in the node DNS aliases")
}

func dnsName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

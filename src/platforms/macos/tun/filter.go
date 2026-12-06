package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Endpoint is a single outbound exception for a dedicated service identity.
// The Darwin adapter obtains these IDs from the installation and addresses
// from the protected resolver rather than accepting either over IPC.
type Endpoint struct {
	Address netip.AddrPort
	UID     uint32
}

type FilterConfig struct {
	PhysicalInterface string
	TunnelInterface   string
	ControlInterfaces []string
	ConnectedLAN      []netip.Prefix
	Node              *Endpoint
	Resolver          *Endpoint
}

// FilterRules always produces a terminating block, including when the current
// network is unavailable. The installer must arrange for this anchor to run
// and the adapter must prove there are no older states bypassing it.
func FilterRules(config FilterConfig) (string, error) {
	if config.TunnelInterface != "" && !utunName.MatchString(config.TunnelInterface) {
		return "", errors.New("invalid interface for the TUN filter")
	}
	if config.PhysicalInterface == "" {
		if len(config.ConnectedLAN) != 0 || config.Node != nil || config.Resolver != nil || config.TunnelInterface != "" {
			return "", errors.New("TUN filter exceptions require a physical interface")
		}
	}
	physical := config.PhysicalInterface
	if physical != "" && !physicalName.MatchString(physical) {
		return "", errors.New("invalid physical interface for the TUN filter")
	}
	controls := slices.Clone(config.ControlInterfaces)
	if physical != "" {
		controls = append(controls, physical)
	}
	slices.Sort(controls)
	rules := []string{"pass quick on lo0 all no state"}
	for _, name := range slices.Compact(controls) {
		if !physicalName.MatchString(name) {
			return "", errors.New("invalid interface for DHCP or IPv6 neighbor discovery")
		}
		rules = append(rules,
			fmt.Sprintf("pass out quick on %s inet proto udp from any port 68 to 255.255.255.255 port 67 no state", name),
			fmt.Sprintf("pass in quick on %s inet proto udp from any port 67 to any port 68 no state", name),
			fmt.Sprintf("pass out quick on %s inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state", name),
			fmt.Sprintf("pass in quick on %s inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546 no state", name),
			fmt.Sprintf("pass quick on %s inet6 proto ipv6-icmp from any to any icmp6-type { 133, 134, 135, 136 } no state", name),
		)
	}
	if physical == "" {
		return strings.Join(append(rules, "block drop quick all"), "\n") + "\n", nil
	}
	if config.TunnelInterface != "" {
		rules = append(rules, "pass quick on "+config.TunnelInterface+" all no state")
	}
	if config.Node != nil && config.Resolver != nil && config.Node.UID == config.Resolver.UID {
		return "", errors.New("node and resolver exceptions require separate service users")
	}
	for _, endpoint := range []*Endpoint{config.Node, config.Resolver} {
		if endpoint == nil {
			continue
		}
		ip := endpoint.Address.Addr()
		if !ip.IsValid() || endpoint.Address.Port() == 0 || endpoint.UID == 0 || ip.Zone() != "" ||
			ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Is4In6() || ip.IsLinkLocalUnicast() {
			return "", errors.New("invalid TUN filter endpoint or service user")
		}
		family := "inet"
		if ip.Is6() {
			family = "inet6"
		}
		rules = append(rules, fmt.Sprintf("pass out quick on %s %s proto tcp from any to %s port %d user %d flags any keep state (if-bound)",
			physical, family, ip, endpoint.Address.Port(), endpoint.UID))
	}
	rules = append(rules,
		fmt.Sprintf("block drop out quick on %s proto { tcp, udp } from any to any port { 53, 853 }", physical),
		fmt.Sprintf("pass quick on %s inet proto udp from any to 224.0.0.251 port 5353 no state", physical),
		fmt.Sprintf("pass quick on %s inet6 proto udp from any to ff02::fb port 5353 no state", physical))

	subnets := make([]string, 0, len(config.ConnectedLAN))
	for _, prefix := range config.ConnectedLAN {
		ip := prefix.Addr()
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix != prefix.Masked() || ip.IsLoopback() ||
			ip.IsMulticast() || ip.Is4In6() {
			return "", errors.New("invalid directly connected LAN prefix")
		}
		family := "inet"
		if ip.Is6() {
			family = "inet6"
		}
		subnets = append(subnets,
			fmt.Sprintf("pass out quick on %s %s to %s no state", physical, family, prefix),
			fmt.Sprintf("pass in quick on %s %s from %s no state", physical, family, prefix))
	}
	slices.Sort(subnets)
	rules = append(rules, slices.Compact(subnets)...)
	rules = append(rules, "block drop quick all")
	return strings.Join(rules, "\n") + "\n", nil
}

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

var publicRoutes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"),
	netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"),
	netip.MustParsePrefix("8000::/1"),
}

var tunnelSubnets = []netip.Prefix{
	netip.MustParsePrefix("198.18.37.0/30"),
	netip.MustParsePrefix("198.18.89.0/30"),
	netip.MustParsePrefix("198.19.54.0/30"),
}

type TunnelAddresses struct {
	Local netip.Addr
	Peer  netip.Addr
}

// ChooseTunnelAddresses avoids every currently assigned subnet, including
// virtual interfaces. It neither claims an address nor edits the route table.
func ChooseTunnelAddresses() (TunnelAddresses, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return TunnelAddresses{}, err
	}
	var assigned []netip.Prefix
	for _, iface := range interfaces {
		addresses, err := interfacePrefixes(&iface)
		if err != nil {
			return TunnelAddresses{}, err
		}
		assigned = append(assigned, addresses...)
	}
	for _, candidate := range tunnelSubnets {
		available := true
		for _, address := range assigned {
			if candidate.Overlaps(address.Masked()) {
				available = false
				break
			}
		}
		if available {
			local := candidate.Addr().Next()
			return TunnelAddresses{Local: local, Peer: local.Next()}, nil
		}
	}
	return TunnelAddresses{}, errors.New("all of the TUN address candidates conflict with active interfaces")
}

// ConfigureUTun takes the open utun's name. The privileged caller closes its
// descriptor after Xray exits, so macOS detaches the interface and its routes
// together, including when the launchd job is terminated. Route additions
// never replace an existing route. On any error, close the owned descriptor.
//
// This mirrors Xray's native macOS path, where IPv6 steering uses interface
// routes and the point-to-point IPv4 peer provides the DNS address.
func ConfigureUTun(ctx context.Context, name string, addresses TunnelAddresses, routes []netip.Prefix) error {
	return configureUTun(ctx, name, addresses, routes, netip.Addr{})
}

// Keep the server reachable through the original physical routing table.
// All added routes still belong to utun and disappear with its descriptor.
func captureExcept(routes []netip.Prefix, endpoint netip.Addr, connectedLAN ...netip.Prefix) []netip.Prefix {
	var result []netip.Prefix
	for _, prefix := range routes {
		if !prefix.Contains(endpoint) {
			result = append(result, prefix)
			continue
		}
		for bits := prefix.Bits() + 1; bits <= endpoint.BitLen(); bits++ {
			sibling := endpoint.AsSlice()
			sibling[(bits-1)/8] ^= 1 << (7 - ((bits - 1) % 8))
			ip, _ := netip.AddrFromSlice(sibling)
			part := netip.PrefixFrom(ip, bits).Masked()
			// More-specific synthetic routes must not override a connected
			// subnet when the chosen server is on or next to the LAN.
			if !slices.ContainsFunc(connectedLAN, func(lan netip.Prefix) bool {
				return lan.Bits() <= bits && lan.Contains(part.Addr())
			}) {
				result = append(result, part)
			}
		}
	}
	return result
}

func configureUTun(ctx context.Context, name string, addresses TunnelAddresses, routes []netip.Prefix, endpoint netip.Addr, connectedLAN ...netip.Prefix) error {
	if !utunName.MatchString(name) || !addresses.Local.Is4() || !addresses.Peer.Is4() ||
		addresses.Local == addresses.Peer {
		return errors.New("invalid interface or IPv4 peer for TUN")
	}
	for _, prefix := range routes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
			return errors.New("invalid interface route for TUN")
		}
	}
	if _, err := macCommand(ctx, "/sbin/ifconfig", name, "inet", addresses.Local.String(), addresses.Peer.String(), "mtu", "1500", "up"); err != nil {
		return fmt.Errorf("could not configure the TUN interface: %w", err)
	}
	for _, prefix := range routes {
		if prefix.Addr().Is6() {
			// Darwin needs an IPv6 address on the interface before it will
			// select IPv6 routes through it. Mirror Xray's native utun
			// setup by deriving a scoped link-local address from local IPv4.
			ip := addresses.Local.As4()
			local6 := netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 12: ip[0], 13: ip[1], 14: ip[2], 15: ip[3]})
			if _, err := macCommand(ctx, "/sbin/ifconfig", name, "inet6", local6.String(), "prefixlen", "64", "alias"); err != nil {
				return fmt.Errorf("could not enable IPv6 on the TUN interface: %w", err)
			}
			break
		}
	}
	ownedRoutes := captureExcept(routes, endpoint, connectedLAN...)
	peerRouted := false
	for _, prefix := range ownedRoutes {
		peerRouted = peerRouted || prefix.Contains(addresses.Peer)
	}
	if !peerRouted {
		ownedRoutes = append(ownedRoutes, netip.PrefixFrom(addresses.Peer, 32))
	}
	for _, prefix := range ownedRoutes {
		// The point-to-point interface can already have its automatically
		// created peer route. It belongs to this fresh interface.
		if prefix.Bits() == 32 && prefix.Addr() == addresses.Peer {
			if iface, err := routeInterface(ctx, addresses.Peer); err == nil && iface == name {
				continue
			}
		}
		family := routeFamily(prefix.Addr())
		if _, err := macCommand(ctx, "/sbin/route", "-n", "add", family, prefix.String(), "-interface", name); err != nil {
			return fmt.Errorf("could not add TUN route %s: %w", prefix, err)
		}
	}
	return checkUTunRoutes(ctx, name, addresses.Peer, routes, endpoint)
}

func checkUTunRoutes(ctx context.Context, name string, peer netip.Addr, routes []netip.Prefix, endpoint netip.Addr) error {
	for _, prefix := range routes {
		address := representativeAddress(prefix)
		if address == endpoint {
			if prefix.Bits() == endpoint.BitLen() {
				continue
			}
			if next := address.Next(); prefix.Contains(next) {
				address = next
			} else {
				address = address.Prev()
			}
		}
		iface, err := routeInterface(ctx, address)
		if err != nil {
			return fmt.Errorf("could not inspect the tunnel route for %s: %w", prefix, err)
		}
		if iface != name {
			return fmt.Errorf("the route for %s uses %s, expected %s", prefix, iface, name)
		}
	}
	if iface, err := routeInterface(ctx, peer); err != nil || iface != name {
		return errors.New("the tunnel DNS address does not route through the tunnel")
	}
	return nil
}

func routeFamily(ip netip.Addr) string {
	if ip.Is4() {
		return "-inet"
	}
	return "-inet6"
}

func representativeAddress(prefix netip.Prefix) netip.Addr {
	// The first addresses of two split default routes are reserved for
	// local networking and loopback. Use public representatives there.
	if prefix == publicRoutes[0] {
		return netip.MustParseAddr("1.0.0.1")
	}
	if prefix == publicRoutes[2] {
		return netip.MustParseAddr("2001:4860:4860::8844")
	}
	ip := prefix.Addr()
	if prefix.Contains(ip.Next()) {
		return ip.Next()
	}
	return ip
}

func routeInterface(ctx context.Context, address netip.Addr) (string, error) {
	output, err := macCommand(ctx, "/sbin/route", "-n", "get", routeFamily(address), address.String())
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(output, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
			return strings.TrimSpace(value), nil
		}
	}
	return "", errors.New("macOS did not report a route interface")
}

func macCommand(ctx context.Context, program string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

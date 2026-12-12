package tun

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSystemResolverReadbackRequiresPrimaryTunnelDNS(t *testing.T) {
	address := netip.MustParseAddr("198.18.37.2")
	output := `DNS configuration

resolver #1
  nameserver[0] : 198.18.37.2
  flags : Supplemental, Request A records
  order : 1

resolver #2
  nameserver[0] : 192.168.1.1

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1`
	if !primaryResolver(output, address) {
		t.Fatal("the sole primary tunnel DNS server was rejected")
	}
	for _, invalid := range []string{
		strings.Replace(output, "  flags", "  nameserver[1] : 192.168.1.1\n  flags", 1),
		strings.Replace(output, "nameserver[0] : 198.18.37.2", "nameserver[0] : 192.168.1.1", 1),
		"DNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 198.18.37.2",
	} {
		if primaryResolver(invalid, address) {
			t.Fatal("a scoped, fallback or non-tunnel resolver was considered primary")
		}
	}
}

func TestBootstrapReplyUsesOnlyRequestedNameAndAliases(t *testing.T) {
	reply := []byte(`{
	  "Status": 0,
	  "Question": [{"name":"node.example.","type":1}],
	  "Answer": [
	    {"name":"unrelated.example.","type":1,"data":"192.0.2.99"},
	    {"name":"node.example.","type":5,"data":"edge.example."},
	    {"name":"edge.example.","type":1,"data":"192.0.2.25"}
	  ]
	}`)
	addresses, err := decodeBootstrapReply(reply, "node.example", 1)
	if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.25") {
		t.Fatalf("unexpected bootstrap answer %v, %v", addresses, err)
	}
	if _, err := decodeBootstrapReply(reply, "another.example", 1); err == nil {
		t.Fatal("an answer for another DNS question was accepted")
	}
}

func TestDefaultRouteProbeDoesNotUseLoopback(t *testing.T) {
	for _, prefix := range publicRoutes {
		probe := representativeAddress(prefix)
		if !prefix.Contains(probe) || probe.IsLoopback() || probe.IsUnspecified() {
			t.Fatalf("invalid route probe %s for %s", probe, prefix)
		}
	}
}

func TestCaptureExceptServer(t *testing.T) {
	for _, pair := range [][2]string{
		{"0.0.0.0/1", "1.0.0.1"}, {"198.51.100.0/24", "198.51.100.0"},
		{"198.51.100.0/24", "198.51.100.255"}, {"198.51.100.1/32", "198.51.100.1"},
		{"::/1", "2001:db8::1"}, {"8000::/1", "ffff::1"},
	} {
		parent := netip.MustParsePrefix(pair[0])
		node := netip.MustParseAddr(pair[1])
		routes := captureExcept([]netip.Prefix{parent}, node)
		// Exactly one sibling for every level down to the excluded host:
		// disjoint siblings therefore cover the entire original prefix minus one IP.
		if len(routes) != node.BitLen()-parent.Bits() {
			t.Fatalf("bad route count for %s", parent)
		}
		for i, r := range routes {
			if r.Bits() != parent.Bits()+i+1 || !parent.Contains(r.Addr()) || r.Contains(node) {
				t.Fatalf("invalid sibling %s for %s", r, node)
			}
			for _, other := range routes[:i] {
				if other.Overlaps(r) {
					t.Fatalf("overlapping capture routes %s and %s", r, other)
				}
			}
		}
	}
	input := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::1/128")}
	for _, endpoint := range []netip.Addr{{}, netip.MustParseAddr("203.0.113.18")} {
		got := captureExcept(input, endpoint)
		if len(got) != 2 || got[0] != input[0] || got[1] != input[1] {
			t.Fatal("changed unrelated capture prefixes")
		}
	}
}

func TestServerExceptionPreservesConnectedLAN(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.0/24")
	for _, node := range []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.0.2")} {
		for _, part := range captureExcept(publicRoutes, node, lan) {
			if part.Contains(node) || (lan.Contains(part.Addr()) && part.Bits() >= lan.Bits()) {
				t.Fatalf("unexpected capture %s", part)
			}
		}
	}
}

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

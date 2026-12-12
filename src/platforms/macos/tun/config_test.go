package tun

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestDialAddressDoesNotChangeTLSOrWebSocketHost(t *testing.T) {
	node, err := ParseProfile([]byte(testProfile))
	if err != nil {
		t.Fatal(err)
	}
	config, err := node.XrayConfig(TunnelConfig{
		Interface:         "utun27",
		PhysicalInterface: "en0",
		NodeAddress:       netip.MustParseAddr("192.0.2.25"),
		DNSAddress:        netip.MustParseAddr("198.18.0.1"),
		DNSUpstreams:      []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"address":"192.0.2.25"`, `"serverName":"node.example"`, `"host":"ws.example"`, `"path":"/node"`,
		`"interface":"en0"`, `"protocol":"tun"`, `"ip":["198.18.0.1/32"]`,
		`"servers":["1.1.1.1","2606:4700:4700::1111"]`,
		`"rewriteAddress":"1.1.1.1"`, `"rules":[{"action":"hijack","qType":"1,28"},{"action":"direct"}]`,
		`"sockopt":{"dialerProxy":"qv2ray-vmess"}`,
	} {
		if !strings.Contains(string(config), fragment) {
			t.Errorf("expected %s in generated configuration", fragment)
		}
	}
}

func TestProfileRejectsConfigurationOutsideAllowlist(t *testing.T) {
	for _, profile := range []string{
		strings.Replace(testProfile, `"protocol": "vmess",`, `"protocol": "vmess", "proxySettings": {},`, 1),
		strings.Replace(testProfile, `"network": "ws",`, `"network": "http",`, 1),
		strings.Replace(testProfile, `"port": 443,`, `"port": 0,`, 1),
		strings.Replace(testProfile, `"security": "tls",`, `"security": "tls", "tlsSettings": {"certificates": [{}]},`, 1),
	} {
		if _, err := ParseProfile([]byte(profile)); err == nil {
			t.Fatal("an unsupported profile was accepted")
		}
	}
}

func TestTransportAuthorityRetainsOriginalTLSName(t *testing.T) {
	const profile = `{
		"outbounds": [{
			"protocol": "vmess",
			"settings": {"vnext": [{
				"address": "node.example", "port": 443,
				"users": [{"id":"81798b79-794e-45fa-abe0-1ae17012c2ec"}]
			}]},
			"streamSettings": {
				"network": "TRANSPORT",
				"security": "tls",
				"tlsSettings": {"serverName": "proxy.example"},
				"wsSettings": {"path": "/node"},
				"grpcSettings": {"serviceName": "tunnel", "multiMode": true}
			}
		}]
	}`
	for _, current := range []struct {
		network string
		setting string
		field   string
	}{
		{"ws", "wsSettings", "host"},
		{"grpc", "grpcSettings", "authority"},
	} {
		t.Run(current.network, func(t *testing.T) {
			node, err := ParseProfile([]byte(strings.Replace(profile, "TRANSPORT", current.network, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if settings, ok := node.stream[current.setting].(object); !ok || settings[current.field] != "proxy.example" {
				t.Fatal("the original TLS virtual host was lost during transport conversion")
			}
		})
	}
}

func TestLiteralIPv6DoesNotAcquireAnExplicitTLSName(t *testing.T) {
	profile := strings.Replace(testProfile, "node.example", "[2001:db8::25]", 1)
	profile = strings.Replace(profile, `"headers": {"Host": "ws.example"}, `, "", 1)
	node, err := ParseProfile([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	if node.Host() != "2001:db8::25" || node.stream["wsSettings"].(object)["host"] != "[2001:db8::25]" {
		t.Fatal("the IPv6 dial address or WebSocket Host lost its transport-specific form")
	}
	if _, present := node.stream["tlsSettings"].(object)["serverName"]; present {
		t.Fatal("a literal IP without an explicit TLS name acquired an SNI override")
	}
	profile = strings.Replace(profile, `"network": "ws"`, `"network": "grpc"`, 1)
	node, err = ParseProfile([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	if _, present := node.stream["grpcSettings"].(object)["authority"]; present {
		t.Fatal("a literal IP without an explicit TLS name acquired a gRPC authority override")
	}
}

func TestFilterRestrictsPhysicalExceptions(t *testing.T) {
	rules, err := FilterRules(FilterConfig{
		PhysicalInterface: "en1",
		TunnelInterface:   "utun27",
		ConnectedLAN:      []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24"), netip.MustParsePrefix("fd00::/64")},
		Node:              &Endpoint{Address: netip.MustParseAddrPort("[2001:db8::2]:443"), UID: 291},
		Resolver:          &Endpoint{Address: netip.MustParseAddrPort("192.0.2.5:443"), UID: 292},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"en1 inet6 proto tcp from any to 2001:db8::2 port 443 user 291",
		"en1 inet proto tcp from any to 192.0.2.5 port 443 user 292",
		"on utun27 all no state",
		"block drop out quick on en1 proto { tcp, udp } from any to any port { 53, 853 }",
		"on en1 inet6 proto udp from any to ff02::fb port 5353",
	} {
		if !strings.Contains(rules, fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	if !strings.HasSuffix(rules, "block drop quick all\n") {
		t.Fatal("filter does not close with a block on all interfaces")
	}
}

func TestFilterLetsSecondaryInterfaceAcquireNetworkWhilePrimaryIsMissing(t *testing.T) {
	rules, err := FilterRules(FilterConfig{ControlInterfaces: []string{"en1", "en2", "en2"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"en1", "en2"} {
		for _, fragment := range []string{
			"on " + name + " inet proto udp from any port 68 to 255.255.255.255 port 67",
			"on " + name + " inet6 proto ipv6-icmp from any to any icmp6-type { 133, 134, 135, 136 }",
		} {
			if strings.Count(rules, fragment) != 1 {
				t.Errorf("the control-plane rule %q should appear exactly once", fragment)
			}
		}
	}
	if strings.Contains(rules, "proto tcp") || strings.Contains(rules, "5353") || !strings.HasSuffix(rules, "block drop quick all\n") {
		t.Fatal("the no-primary-interface rules permit ordinary external traffic")
	}
}

func TestVMessEditorForwardProxyFlag(t *testing.T) {
	want, err := ParseProfile([]byte(testProfile))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"false", "true", "null", "0", `"false"`, "{}"} {
		t.Run(value, func(t *testing.T) {
			data := strings.Replace(testProfile, `"protocol": "vmess",`,
				`"protocol": "vmess", "_QV2RAY_USE_GLOBAL_FORWARD_PROXY_": `+value+",", 1)
			got, err := ParseProfile([]byte(data))
			if value == "false" {
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("disabled editor flag changed the node: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "forward proxy") {
				t.Fatalf("expected forward proxy rejection, got %v", err)
			}
		})
	}
}

func TestVMessOutboundDefaults(t *testing.T) {
	want, err := ParseProfile([]byte(testProfile))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, bind string
		mux        bool
		wantError  string
	}{
		{"Qt defaults", "0.0.0.0", false, ""},
		{"IPv6 unspecified", "::", false, ""},
		{"empty", "", false, ""},
		{"fixed IPv4", "192.0.2.10", false, "sendThrough"},
		{"fixed IPv6", "2001:db8::10", false, "sendThrough"},
		{"interface name", "en0", false, "sendThrough"},
		{"scoped address", "::%en0", false, "sendThrough"},
		{"enabled mux", "0.0.0.0", true, "mux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var profile struct {
				Outbounds []object `json:"outbounds"`
			}
			if err := json.Unmarshal([]byte(testProfile), &profile); err != nil {
				t.Fatal(err)
			}
			out := profile.Outbounds[0]
			out["sendThrough"] = tc.bind
			out["mux"] = object{}
			if tc.mux {
				out["mux"] = object{"enabled": true}
			}
			data, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseProfile(data)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("wildcard did not produce the default node: %v", err)
			}
		})
	}
}

func TestXrayEditorStreamsStayWithinTUNPolicy(t *testing.T) {
	patch := func(fragment string) []byte {
		return []byte(strings.Replace(testProfile, `"security": "tls",`, fragment+",", 1))
	}
	node, err := ParseProfile(patch(`"security":"tls","tlsSettings":{"fingerprint":"chrome","serverName":"origin.example"}`))
	if err != nil {
		t.Fatal(err)
	}
	tls := node.stream["tlsSettings"].(object)
	if tls["fingerprint"] != "chrome" || tls["serverName"] != "origin.example" {
		t.Fatal("TLS fingerprint or SNI changed")
	}
	for _, extra := range []string{
		`"security":"tls","tlsSettings":{"fingerprint":"unknown"}`,
		`"security":"tls","tlsSettings":{"fingerprint":"chrome","allowInsecure":true}`,
		`"security":"tls","tlsSettings":{"fingerprint":"chrome","certificates":[{}]}`,
		`"security":"reality","realitySettings":{"serverName":"example.test"}`,
		`"security":"tls","unknownSettings":{}`,
	} {
		if _, err := ParseProfile(patch(extra)); err == nil {
			t.Fatalf("accepted unsupported settings: %s", extra)
		}
	}
	for _, fragment := range []string{
		`"network":"xhttp","xhttpSettings":{"path":"/qv"}`,
		`"network":"raw","rawSettings":{"header":{"type":"http"}}`,
		`"network":"raw","rawSettings":{"sockopt":{}}`,
	} {
		if _, err := ParseProfile([]byte(strings.Replace(testProfile, `"network": "ws"`, fragment, 1))); err == nil {
			t.Fatalf("accepted unsupported transport: %s", fragment)
		}
	}
	for _, host := range []string{"edge.example", "bad\\r\\nHost: another"} {
		profile := strings.Replace(testProfile, `"headers": {"Host": "ws.example"}`, `"host":"`+host+`"`, 1)
		got, err := ParseProfile([]byte(profile))
		if host == "edge.example" {
			if err != nil || got.stream["wsSettings"].(object)["host"] != host {
				t.Fatalf("WebSocket host not retained: %v", err)
			}
		} else if err == nil {
			t.Fatal("accepted a malformed WebSocket host")
		}
	}
}

func TestWebSocketHostAliasesAndConflicts(t *testing.T) {
	for _, tc := range []struct {
		name, hostFields string
		valid            bool
	}{
		{"standalone", `"host":"edge.example","headers":{"X-Keep":"test"}`, true},
		{"header", `"headers":{"hOsT":"edge.example","X-Keep":"test"}`, true},
		{"identical", `"host":"edge.example","headers":{"host":"edge.example","Host":"edge.example","X-Keep":"test"}`, true},
		{"conflicting", `"host":"edge.example","headers":{"Host":"other.example"}`, false},
		{"conflicting header case", `"headers":{"HOST":"edge.example","hOsT":"other.example"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := strings.Replace(testProfile, `"headers": {"Host": "ws.example"}`, tc.hostFields, 1)
			profile = strings.Replace(profile, `"security": "tls",`, `"security":"tls","tlsSettings":{"serverName":"origin.example"},`, 1)
			node, err := ParseProfile([]byte(profile))
			if !tc.valid {
				if err == nil || !strings.Contains(err.Error(), "Conflicting WebSocket Host") {
					t.Fatalf("expected a WebSocket Host error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ws := node.stream["wsSettings"].(object)
			headers := ws["headers"].(map[string]string)
			if ws["host"] != "edge.example" || len(headers) != 1 || headers["X-Keep"] != "test" || node.stream["tlsSettings"].(object)["serverName"] != "origin.example" {
				t.Fatal("incorrect Host, TLS SNI or custom headers")
			}
		})
	}
}

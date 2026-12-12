package tun

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This check uses Xray's config parser without starting a TUN interface.
func TestXrayAcceptsGeneratedTUNConfig(t *testing.T) {
	binary := os.Getenv("QV2RAY_TEST_XRAY")
	if binary == "" {
		t.Skip("set QV2RAY_TEST_XRAY to the pinned Xray binary")
	}
	path, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	run := func(input []byte, arguments ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, path, arguments...)
		command.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
		command.Stdin = bytes.NewReader(input)
		return command.CombinedOutput()
	}
	version, err := run(nil, "version")
	if err != nil || !strings.HasPrefix(string(version), "Xray "+XrayVersion+" ") {
		t.Fatalf("expected Xray %s: %s (%v)", XrayVersion, version, err)
	}
	for _, transport := range []string{"tcp", "raw", "ws", "grpc"} {
		t.Run(transport, func(t *testing.T) {
			profile := strings.Replace(testProfile, `"network": "ws"`, `"network": "`+transport+`"`, 1)
			if transport == "raw" {
				profile = strings.Replace(profile, `"security": "tls",`, `"security":"tls", "tlsSettings":{"fingerprint":"chrome"}, "rawSettings":{"header":{"type":"none"}},`, 1)
			}
			node, err := ParseProfile([]byte(profile))
			if err != nil {
				t.Fatal(err)
			}
			configuration, err := node.XrayConfig(TunnelConfig{
				Interface: "utun27", PhysicalInterface: "en0",
				NodeAddress:  netip.MustParseAddr("192.0.2.25"),
				DNSAddress:   netip.MustParseAddr("198.18.37.2"),
				DNSUpstreams: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
			})
			if err != nil {
				t.Fatal(err)
			}
			if output, err := run(configuration, "run", "-test", "-c", "stdin:"); err != nil {
				t.Fatalf("Xray rejected the generated fixture: %s (%v)", output, err)
			}
		})
	}
}

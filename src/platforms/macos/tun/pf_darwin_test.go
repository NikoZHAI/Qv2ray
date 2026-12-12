package tun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPFVerifyRequiresFirstAnchorAndNoSkippedPhysicalInterfaces(t *testing.T) {
	const validRoot = "anchor \"org.qv2ray.tun\" quick all\nanchor \"com.apple/*\" all\n"
	const active = "pass quick on lo0 all no state\nblock drop quick all"
	for _, test := range []struct {
		name       string
		root       string
		interfaces string
		ready      bool
	}{
		{"actual Darwin root", "scrub-anchor \"com.apple/*\" all fragment reassemble\r\n" + validRoot, "lo0 (skip)\nen0", true},
		{"scrub then earlier filter", "scrub in all\npass quick all\n" + validRoot, "en0", false},
		{"foreign anchor", "anchor \"other\" quick all\n" + validRoot, "en0", false},
		{"unknown directive", "unknown quick all\n" + validRoot, "en0", false},
		{"only scrub", "scrub in all\n", "en0", false},
		{"owned", validRoot, "lo0 (skip)\nen0\n", true},
		{"second", "pass quick all\n" + validRoot, "en0\n", false},
		{"skipped", validRoot, "en0 (skip)\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			guard := &PFGuard{verified: true, record: &filterRecord{Token: "20", Rules: active}}
			guard.run = func(_ context.Context, _ string, args ...string) (string, string, error) {
				switch strings.Join(args, " ") {
				case "-sr":
					return test.root, "", nil
				case "-v -s Interfaces":
					return test.interfaces, "", nil
				case "-a org.qv2ray.tun -sr":
					return active, "", nil
				case "-s References":
					return "PID Process Name TOKEN TIMESTAMP\n11 pfctl 20 start\n", "", nil
				case "-s info":
					return "Status: Enabled", "", nil
				default:
					return "", "", errors.New("unexpected PF call")
				}
			}
			if err := guard.Verify(context.Background()); (err == nil) != test.ready || guard.verified != test.ready {
				t.Fatalf("unexpected PF verification state %v, %v", guard.verified, err)
			}
		})
	}
}

func TestPFReleaseUsesOnlyOwnToken(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "pf.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	guard := &PFGuard{path: path, verified: true, record: &filterRecord{Token: "20"}}
	var commands []string
	references := "11 pfctl 20 start\n12 pfctl 21 start\n"
	guard.run = func(_ context.Context, input string, args ...string) (string, string, error) {
		command := strings.Join(args, " ")
		commands = append(commands, command)
		switch command {
		case "-a org.qv2ray.tun -o none -f -":
			if input != "" {
				t.Fatal("release should load an empty child anchor")
			}
		case "-a org.qv2ray.tun -sr":
		case "-s References":
			return references, "", nil
		case "-X 20":
			references = "12 pfctl 21 start\n"
		default:
			return "", "", errors.New("unexpected PF call")
		}
		return "", "", nil
	}
	if err := guard.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"-a org.qv2ray.tun -o none -f -", "-a org.qv2ray.tun -sr", "-s References", "-X 20", "-s References"}
	if !slices.Equal(commands, want) || guard.record != nil || guard.verified {
		t.Fatalf("unexpected release result %v, %v", commands, guard.record)
	}
}

func TestPFRecoversCapturedTokenAfterCrash(t *testing.T) {
	directory := t.TempDir()
	guard := &PFGuard{path: filepath.Join(directory, "pf.json"), record: &filterRecord{
		BootID: "current", AcquiringReference: true, Rules: "block drop quick all",
	}}
	if err := os.WriteFile(guard.referenceOutputPath(), []byte("pf enabled\nToken : 103\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := guard.recoverReference(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(guard.path)
	var record filterRecord
	if err != nil || decodeStrict(data, &record) != nil || record.Token != "103" || record.AcquiringReference {
		t.Fatalf("reference was not recovered into the durable record: %+v (%v)", record, err)
	}
}

func TestPFReleaseRejectsUnrecordedRules(t *testing.T) {
	guard := &PFGuard{run: func(_ context.Context, _ string, args ...string) (string, string, error) {
		if !slices.Equal(args, []string{"-a", PFAnchor, "-sr"}) {
			t.Fatalf("unexpected PF command: %v", args)
		}
		return "block drop quick all\n", "", nil
	}}
	if err := guard.Release(context.Background()); err == nil {
		t.Fatal("unrecorded rules were reported as released")
	}
}

func TestAIOBootRules(t *testing.T) {
	const observed = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"org.qv2ray.aio.tun\" quick all\nanchor \"com.apple/*\" all\n"
	if !firstFilterIsAnchor(observed, "org.qv2ray.aio.tun") {
		t.Fatal("first filter anchor on macOS was rejected")
	}
}

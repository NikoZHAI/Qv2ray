package tun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testProfile = `{
	"outbounds": [{
		"protocol": "vmess",
		"settings": {"vnext": [{
			"address": "node.example",
			"port": 443,
			"users": [{"id": "81798b79-794e-45fa-abe0-1ae17012c2ec"}]
		}]},
		"streamSettings": {
			"network": "ws",
			"security": "tls",
			"wsSettings": {"headers": {"Host": "ws.example"}, "path": "/node"}
		}
	}]
}`

type recordedPlatform struct {
	calls      []string
	fail       string
	generation uint64
}

func (p *recordedPlatform) call(operation string) error {
	p.calls = append(p.calls, operation)
	if p.fail == operation {
		return errors.New(operation)
	}
	return nil
}

func (p *recordedPlatform) Arm(context.Context) error         { return p.call("arm") }
func (p *recordedPlatform) Stop(context.Context) error        { return p.call("stop") }
func (p *recordedPlatform) Verify(context.Context) error      { return p.call("verify") }
func (p *recordedPlatform) CheckTunnel(context.Context) error { return p.call("check tunnel") }
func (p *recordedPlatform) Release(context.Context) error     { return p.call("release") }

func (p *recordedPlatform) Start(_ context.Context, _ Node, generation uint64) error {
	p.generation = generation
	return p.call("start")
}

type recordedStore struct {
	platform *recordedPlatform
	intent   *Intent
}

func (p *recordedPlatform) Preflight(context.Context, Node) error { return p.call("preflight") }

func (s *recordedStore) Save(intent Intent) error {
	if err := s.platform.call("save"); err != nil {
		return err
	}
	s.intent = &intent
	return nil
}

func (s *recordedStore) Clear() error {
	if err := s.platform.call("clear"); err != nil {
		return err
	}
	s.intent = nil
	return nil
}

var testSelection = Selection{Connection: "node", Group: "group"}

func TestFailedPreflightLeavesExistingIntentUntouched(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	store := &recordedStore{platform: platform}
	session := NewSession(platform, store)
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	existing := store.intent
	platform.calls, platform.fail = nil, "preflight"
	if err := session.Preflight(ctx, []byte(testProfile)); err == nil {
		t.Fatal("expected the platform preflight to fail")
	}
	expectCalls(t, platform, "preflight")
	if store.intent != existing || session.Status().State != Connected {
		t.Fatal("preflight changed a running session")
	}
}

func expectCalls(t *testing.T, p *recordedPlatform, want ...string) {
	t.Helper()
	if !slices.Equal(p.calls, want) {
		t.Fatalf("calls = %v, want %v", p.calls, want)
	}
}

func TestStartupFailureKeepsProtection(t *testing.T) {
	platform := &recordedPlatform{fail: "start"}
	store := &recordedStore{platform: platform}
	session := NewSession(platform, store)
	if err := session.Enable(context.Background(), testSelection, []byte(testProfile)); err == nil {
		t.Fatal("expected a startup failure")
	}
	expectCalls(t, platform, "save", "arm", "stop", "start", "stop", "verify")
	if session.Status().State != Offline || store.intent == nil {
		t.Fatal("startup failure lost the protection intent")
	}
}

func TestFailedGuardNeverStartsTunnel(t *testing.T) {
	platform := &recordedPlatform{fail: "arm"}
	session := NewSession(platform, &recordedStore{platform: platform})
	if err := session.Enable(context.Background(), testSelection, []byte(testProfile)); err == nil {
		t.Fatal("expected an arm failure")
	}
	expectCalls(t, platform, "save", "arm")
	if session.Status().State != Unverified {
		t.Fatal("an unverified filter was reported as active protection")
	}
}

func TestSwitchAndDelayedExitRetainProtection(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	session := NewSession(platform, &recordedStore{platform: platform})
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	previous := platform.generation
	platform.calls = nil
	if err := session.Enable(ctx, Selection{Connection: "second", Group: "group"}, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	session.CoreExited(ctx, previous)
	expectCalls(t, platform, "save", "arm", "stop", "start", "verify")
	if status := session.Status(); status.Connection != "second" || status.State != Connected {
		t.Fatalf("unexpected status after delayed notification: %+v", status)
	}
	platform.calls = nil
	session.CoreExited(ctx, platform.generation)
	expectCalls(t, platform, "stop", "verify")
	if session.Status().State != Offline {
		t.Fatal("core exit did not mark the protected tunnel offline")
	}
}

func TestRecoverInterruptedDisableDoesNotArm(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	store := &recordedStore{platform: platform}
	session := NewSession(platform, store)
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	platform.calls, platform.fail = nil, "clear"
	if err := session.Disable(ctx); err == nil {
		t.Fatal("expected the journal removal to fail")
	}
	expectCalls(t, platform, "save", "stop", "release", "clear")
	if store.intent == nil || !store.intent.DisableRequested {
		t.Fatal("the request to disable was not recorded before release")
	}
	platform.calls, platform.fail = nil, ""
	recovered := NewSession(platform, store)
	if err := recovered.Recover(ctx, *store.intent); err != nil {
		t.Fatal(err)
	}
	expectCalls(t, platform, "stop", "release", "clear")
	if recovered.Status().State != Disabled {
		t.Fatal("restart did not finish disabling TUN")
	}
}

func TestMissingSelectionCanReleaseOwnedProtectionAfterRestart(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(directory, "current-boot")
	if err != nil {
		t.Fatal(err)
	}
	platform := &recordedPlatform{fail: "release"}
	session := NewSession(platform, journal)
	session.RequireRecovery("Missing selection")
	if session.Status().State != Unverified {
		t.Fatal("possible orphaned protection was shown as disabled")
	}
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err == nil {
		t.Fatal("enable unexpectedly replaced unresolved protection")
	}
	expectCalls(t, platform)
	if err := session.Disable(ctx); err == nil {
		t.Fatal("expected release to fail")
	}
	expectCalls(t, platform, "stop", "release", "verify")
	record, err := journal.Load()
	if err != nil || record == nil || !record.DisableRequested || len(record.Profile) != 0 || record.Connection != "" {
		t.Fatalf("expected a durable recovery-only disable request, got %+v (%v)", record, err)
	}
	platform.calls, platform.fail = nil, ""
	restarted := NewSession(platform, journal)
	if err := restarted.Recover(ctx, *record); err != nil {
		t.Fatal(err)
	}
	expectCalls(t, platform, "stop", "release")
	if restarted.Status().State != Disabled {
		t.Fatal("restart did not finish the requested recovery")
	}
}

func TestProtectionMarkerSurvivesAnUnclearedIntent(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(directory, "current-boot")
	if err != nil {
		t.Fatal(err)
	}
	journal.marker = filepath.Join(t.TempDir(), "protection-pending")
	intent := Intent{Selection: testSelection, Profile: []byte(testProfile)}
	if err := journal.Save(intent); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(journal.marker)
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("expected a marker with no profile information, got %q (%v)", data, err)
	}
	if err := os.Remove(journal.path()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(journal.path(), 0700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(journal.path(), "contents")
	if err := os.WriteFile(child, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := journal.Clear(); err == nil {
		t.Fatal("expected a failure clearing a non-empty journal path")
	}
	if _, err := os.Stat(journal.marker); err != nil {
		t.Fatalf("uncleared intent lost the protection marker: %v", err)
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	if err := journal.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal.marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("protection marker was not cleared: %v", err)
	}
}

func TestDisableDoesNotReleaseBeforeNetworkRestoration(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	store := &recordedStore{platform: platform}
	session := NewSession(platform, store)
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	platform.calls, platform.fail = nil, "stop"
	if err := session.Disable(ctx); err == nil {
		t.Fatal("expected route or DNS cleanup to fail")
	}
	expectCalls(t, platform, "save", "stop", "verify")
	if session.Status().State != Offline || store.intent == nil || !store.intent.DisableRequested {
		t.Fatal("failed cleanup lost the protection or disable intent")
	}
}

func TestChangedRoutesOrDNSRepairWithoutReleasingProtection(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	session := NewSession(platform, &recordedStore{platform: platform})
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	platform.calls, platform.fail = nil, "check tunnel"
	if err := session.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	expectCalls(t, platform, "verify", "check tunnel", "arm", "stop", "start", "verify")
	if session.Status().State != Connected {
		t.Fatal("the repaired connection did not report connected")
	}
}

func TestCancelledDisableDoesNotChangeDurableIntent(t *testing.T) {
	ctx := context.Background()
	platform := &recordedPlatform{}
	store := &recordedStore{platform: platform}
	session := NewSession(platform, store)
	if err := session.Enable(ctx, testSelection, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	platform.calls = nil
	if err := session.Disable(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancelled request, got %v", err)
	}
	expectCalls(t, platform)
	if store.intent == nil || store.intent.DisableRequested || session.Status().State != Connected {
		t.Fatal("a cancelled request changed the protection intent")
	}
}

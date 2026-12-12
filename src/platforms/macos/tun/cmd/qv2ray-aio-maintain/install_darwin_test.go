package main

import (
	"errors"
	"fmt"
	tun "github.com/Qv2ray/Qv2ray/src/platforms/macos/tun"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Model launchd and Directory Services, but use real files, rename, rollback,
// receipts, user-facing application links, and the current boot identifier.
func TestInstallLifecycle(t *testing.T) {
	oldBase, oldPF, oldPlist, oldApps, oldState, oldSocket, oldID := base, pf, plist, applications, runState, tun.SocketPath, releaseID
	osCommand, owner, root, identities, ready := command, resolveOwner, checkRoot, serviceAccounts, serviceReady
	defer func() {
		base, pf, plist, applications, runState, tun.SocketPath, releaseID = oldBase, oldPF, oldPlist, oldApps, oldState, oldSocket, oldID
		command, resolveOwner, checkRoot, serviceAccounts, serviceReady = osCommand, owner, root, identities, ready
	}()
	previousCheck := checkCore
	defer func() { checkCore = previousCheck }()
	checkCore = func(int) error { return nil }
	dir := t.TempDir()
	base = filepath.Join(dir, "install")
	applications = filepath.Join(dir, "apps")
	pf = filepath.Join(dir, "pf.conf")
	plist = filepath.Join(dir, "job.plist")
	runState = filepath.Join(dir, "run")
	tun.SocketPath = filepath.Join(dir, "control", "socket")
	for _, p := range []string{base, applications, runState} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	oldApp := filepath.Join(applications, "qv2ray.app")
	os.WriteFile(oldApp, []byte("legacy"), 0644)
	checkRoot = func(string) error { return nil }
	resolveOwner = func() (string, error) { return "501", nil }
	ids := []account{
		{"_qvaio_core", 490, "11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111112"},
		{"_qvaio_dns", 489, "22222222-2222-4222-8222-222222222221", "22222222-2222-4222-8222-222222222222"},
	}
	installedAccounts := false
	serviceAccounts = func(create bool) ([]account, error) {
		installedAccounts = create
		if create {
			return ids, save("accounts.json", ids)
		}
		return nil, remove(base + "/accounts.json")
	}
	running := false
	command = func(_ []byte, path string, args ...string) (string, error) {
		switch path {
		case "/usr/bin/dscl":
			if args[1] == "-list" {
				return "", nil
			}
			for _, a := range ids {
				if args[2] == "/Users/"+a.Name {
					return fmt.Sprintf("UniqueID: %d\nPrimaryGroupID: %d\nGeneratedUID: %s\nUserShell: /usr/bin/false\nNFSHomeDirectory: /var/empty\nPassword: *", a.ID, a.ID, a.UserUUID), nil
				}
				if args[2] == "/Groups/"+a.Name {
					return fmt.Sprintf("PrimaryGroupID: %d\nGeneratedUID: %s", a.ID, a.GroupUUID), nil
				}
			}
			return "", errors.New("unknown account")
		case "/usr/bin/codesign":
			return "", nil
		case "/usr/bin/pgrep":
			return "", exec.Command("/usr/bin/false").Run()
		case "/sbin/pfctl":
			return "anchor \"" + label + "\" quick all\n", nil
		case "/bin/launchctl":
			switch args[0] {
			case "print":
				if !running {
					return "", errors.New("Could not find service")
				}
			case "bootstrap":
				running = true
			case "bootout":
				running = false
			}
			return "", nil
		}
		if strings.HasSuffix(path, "/qv2ray-tund") && len(args) == 1 && args[0] == "--release-after-stop" {
			return "", nil
		}
		return "", fmt.Errorf("unexpected host operation %v", args)
	}
	first := "111111111111111111111111"
	second := "222222222222222222222222"
	for _, id := range []string{first, second} {
		os.MkdirAll(release(id), 0755)
	}
	record := func() receipt {
		t.Helper()
		var r receipt
		if err := load("install.json", &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	releaseID = first
	os.WriteFile(pf, []byte("# custom layout\n"), 0644)
	if err := install(); err != nil || record().Problem == "" || installedAccounts || !absent(plist) {
		t.Fatalf("ordinary-only install failed: %v", err)
	}
	original := "scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"
	os.WriteFile(pf, []byte(original), 0644)
	if err := install(); err != nil || record().PendingBoot == "" || !installedAccounts || absent(plist) {
		t.Fatalf("repair failed: %v", err)
	}
	// Manual deletion before the first reboot leaves only the system plist,
	// service accounts and the marked PF entry, exactly as on the reported Mac.
	savedJob, _ := os.ReadFile(plist)
	if err := os.RemoveAll(base); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(release(first), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{gui, maintenance} {
		remove(filepath.Join(applications, name))
	}
	for _, changed := range [][]byte{
		[]byte(strings.Replace(string(savedJob), "--owner-uid</string><string>501", "--owner-uid</string><string>502", 1)),
		[]byte(strings.Replace(string(savedJob), "<true/>", "<false/>", 1)),
	} {
		os.WriteFile(plist, changed, 0644)
		if e := install(); e == nil || !absent(base+"/accounts.json") || !absent(base+"/pf.before") {
			t.Fatalf("adopted a foreign job: %v", e)
		}
	}
	os.WriteFile(plist, savedJob, 0644)
	before, _ := os.ReadFile(pf)
	before = append(before, []byte("# user's later change\n")...)
	os.WriteFile(pf, before, 0644)
	original += "# user's later change\n"
	if e := install(); e != nil || record().PendingBoot == "" || running {
		t.Fatalf("could not reinstall before reboot: %v", e)
	}
	if after, _ := os.ReadFile(pf); string(after) != string(before) {
		t.Fatal("recovery changed staged PF")
	}
	if backup, _ := os.ReadFile(base + "/pf.before"); string(backup) != original {
		t.Fatal("PF backup lost unrelated changes")
	}
	os.Remove(base + "/accounts.json")
	if e := install(); e != nil {
		t.Fatalf("retry after partial receipt loss: %v", e)
	}
	r := record()
	r.PendingBoot = "previous-boot"
	save("install.json", r)
	previous, _ := os.ReadFile(plist)
	releaseID = second
	serviceReady = func(id string) error {
		if id == second {
			return errors.New("unhealthy upgrade")
		}
		return nil
	}
	if err := install(); err == nil {
		t.Fatal("unhealthy upgrade accepted")
	}
	target, _ := os.Readlink(base + "/current")
	restored, _ := os.ReadFile(plist)
	if target != release(first) || record().Release != first || string(restored) != string(previous) {
		t.Fatal("previous version not restored")
	}
	serviceReady = func(string) error { return nil }
	if err := install(); err != nil || record().Release != second || !running {
		t.Fatalf("upgrade: %v", err)
	}
	os.WriteFile(runState+"/intent.json", []byte("{}"), 0600)
	if err := install(); err == nil || !running {
		t.Fatal("upgrade touched active protection")
	}
	if data, _ := os.ReadFile(oldApp); string(data) != "legacy" {
		t.Fatal("changed legacy app")
	}
	if data, _ := os.ReadFile(pf); strings.Count(string(data), marker) != 1 {
		t.Fatal("duplicated PF anchor")
	}
	os.Remove(runState + "/intent.json")
	if err := performAction("recover"); err != nil || running || record().Problem == "" {
		t.Fatalf("emergency recovery: %v", err)
	}
	if err := performAction("uninstall"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(pf); string(data) != original || installedAccounts || !absent(plist) || !absent(filepath.Join(applications, gui)) || absent(oldApp) {
		t.Fatal("uninstall did not preserve the original environment")
	}

}

// Optional read-only integration check for a real leftover installation.
func TestInspectHostResidue(t *testing.T) {
	owner := os.Getenv("QV_AIO_TEST_ORPHAN_OWNER")
	if owner == "" {
		t.Skip("no host residue requested")
	}
	data, err := os.ReadFile(plist)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = inspectResidue(owner, data)
	if err != nil {
		t.Fatal(err)
	}
}

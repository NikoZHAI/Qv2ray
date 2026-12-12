// The installer and the Finder maintenance app use only root-owned release
// directories. No privileged executable is loaded from /Applications.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	tun "github.com/Qv2ray/Qv2ray/src/platforms/macos/tun"
)

var base = "/Library/PrivilegedHelperTools/org.qv2ray.aio"

const label = "org.qv2ray.aio.tun"

var plist = "/Library/LaunchDaemons/" + label + ".plist"
var pf = "/private/etc/pf.conf"

const marker = "# Qv2ray AIO\nanchor \"org.qv2ray.aio.tun\" quick\n"

var runState = "/var/run/qv2ray-aio-tun-state"

const job = "system/" + label
const gui = "Qv2ray AIO.app"
const maintenance = "Qv2ray AIO Maintenance.app"

var applications = "/Applications"
var command = systemCommand
var checkRoot = checkRootPath
var resolveOwner = consoleOwner
var serviceAccounts = accounts
var serviceReady = waitReady
var checkCore = func(id int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := tun.NewXray(ctx, uint32(id), uint32(id))
	return err
}
var releaseID = "development"
var validID = regexp.MustCompile("^[a-f0-9]{24}$")

type receipt struct {
	Release     string `json:"release"`
	Owner       string `json:"owner"`
	PendingBoot string `json:"pendingBoot,omitempty"`
	Problem     string `json:"problem,omitempty"`
}

func release(id string) string { return filepath.Join(base, "releases", id) }
func systemCommand(input []byte, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "HOME=/var/empty"}
	cmd.Dir = "/var/empty"
	cmd.Stdin = bytes.NewReader(input)
	var out, diagnostic bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %v: %w %s", path, args, err, strings.TrimSpace(diagnostic.String()))
	}
	return out.String(), nil
}
func run(path string, args ...string) error { _, err := command(nil, path, args...); return err }
func atomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".aio-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if path == pf {
		info, e := os.Stat(path)
		if e != nil {
			f.Close()
			return e
		}
		if e = f.Chown(-1, int(info.Sys().(*syscall.Stat_t).Gid)); e != nil {
			f.Close()
			return e
		}
	}
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomic(filepath.Join(base, name), b, 0644)
}
func load(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(base, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
func absent(path string) bool { _, err := os.Lstat(path); return errors.Is(err, os.ErrNotExist) }
func remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func checkRootPath(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&(os.ModeSymlink|0022) != 0 {
			return fmt.Errorf("unsafe installation path %s", p)
		}
		if p == "/" {
			return nil
		}
	}
}
func validatePF(data []byte) error {
	out, err := command(data, "/sbin/pfctl", "-o", "none", "-nvf", "-")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "anchor ") || strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") || strings.HasPrefix(line, "match ") {
			if line == "anchor \""+label+"\" quick" || line == "anchor \""+label+"\" quick all" {
				return nil
			}
			break
		}
	}
	return errors.New("现有 PF 规则优先于 AIO，无法核验 TUN 保护")
}
func changePF(install bool) error {
	if err := checkRoot(pf); err != nil {
		return err
	}
	orig, err := os.ReadFile(pf)
	if err != nil {
		return err
	}
	s := string(orig)
	already := strings.Count(s, marker)
	if already > 1 || strings.Count(s, "\""+label+"\"") != already {
		return errors.New("AIO PF entry changed; inspect before repair")
	}
	next := s
	if install {
		if already == 0 {
			lines := strings.SplitAfter(s, "\n")
			at := -1
			for i, line := range lines {
				if strings.TrimSpace(line) == "anchor \"com.apple/*\"" {
					if at >= 0 {
						return errors.New("ambiguous Apple PF anchor")
					}
					at = i
				}
			}
			if at < 0 {
				return errors.New("缺少 Apple PF 入口")
			}
			lines[at] = marker + lines[at]
			next = strings.Join(lines, "")
		} else if absent(base + "/pf.before") {
			return errors.New("AIO PF entry has no ownership record")
		}
		if err := validatePF([]byte(next)); err != nil {
			return err
		}
		if absent(base + "/pf.before") {
			if err := atomic(base+"/pf.before", orig, 0600); err != nil {
				return err
			}
		}
	} else if already == 1 {
		if absent(base + "/pf.before") {
			return errors.New("missing AIO PF ownership record")
		}
		next = strings.Replace(s, marker, "", 1)
		if _, err := command([]byte(next), "/sbin/pfctl", "-nvf", "-"); err != nil {
			return err
		}
	}
	if next == s {
		return nil
	}
	current, err := os.ReadFile(pf)
	if err != nil || !bytes.Equal(orig, current) {
		return errors.New("PF configuration changed concurrently")
	}
	info, err := os.Stat(pf)
	if err != nil {
		return err
	}
	return atomic(pf, []byte(next), info.Mode().Perm())
}
func switchCurrent(id string) error {
	if !validID.MatchString(id) {
		return errors.New("invalid release ID")
	}
	tmp := base + "/.next"
	if err := remove(tmp); err != nil {
		return err
	}
	if err := os.Symlink(release(id), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, base+"/current")
}
func appLinks(install bool) error {
	for _, name := range []string{gui, maintenance} {
		path := filepath.Join(applications, name)
		target := base + "/current/" + name
		if absent(path) {
			if install {
				if err := os.Symlink(target, path); err != nil {
					return err
				}
			}
			continue
		}
		linked, err := os.Readlink(path)
		if err != nil || linked != target {
			return fmt.Errorf("应用位置已被其他文件占用: %s", path)
		}
		if !install {
			if err := remove(path); err != nil {
				return err
			}
		}
	}
	return nil
}
func loaded() (bool, error) {
	_, err := command(nil, "/bin/launchctl", "print", job)
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), "Could not find service") {
		return false, nil
	}
	return false, err
}
func stop() error {
	yes, err := loaded()
	if err != nil || !yes {
		return err
	}
	if err := run("/bin/launchctl", "bootout", job); err != nil {
		return err
	}
	// bootout may return before the old helper has released its lock. A
	// premature bootstrap would report a failed upgrade or repair.
	deadline := time.Now().Add(12 * time.Second)
	for {
		active, err := loaded()
		if err != nil {
			return err
		}
		if !active {
			lock, err := os.OpenFile(filepath.Join(runState, "daemon.lock"), os.O_RDWR|syscall.O_NOFOLLOW, 0)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			lock.Close()
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				return err
			}
		}
		if time.Now().After(deadline) {
			return errors.New("旧版 TUN 服务仍在退出，请稍后重试")
		}
		time.Sleep(150 * time.Millisecond)
	}
}
func status() (tun.Response, error) {
	var reply tun.Response
	c, err := net.DialTimeout("unix", tun.SocketPath, time.Second)
	if err != nil {
		return reply, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if err = json.NewEncoder(c).Encode(tun.Request{Version: 2, Action: "status"}); err == nil {
		err = json.NewDecoder(c).Decode(&reply)
	}
	return reply, err
}
func inactive() error {
	for _, p := range []string{filepath.Dir(tun.SocketPath) + "/protection-pending", runState + "/intent.json", runState + "/pf.json", runState + "/tunnel.json"} {
		if !absent(p) {
			return errors.New("请先从托盘禁用 TUN，或运行应急解除")
		}
	}
	if live, err := loaded(); err != nil {
		return err
	} else if live {
		r, err := status()
		if err != nil {
			return err
		}
		if r.Status.State != tun.Disabled {
			return errors.New("请先禁用 TUN")
		}
	}
	return nil
}
func waitReady(id string) error {
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		r, err := status()
		if err == nil && r.Build == id && r.Version == 2 && r.Status.State == tun.Disabled && r.Readiness == "" {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("新版本 TUN 服务就绪检查失败")
}
func consoleOwner() (string, error) {
	i, err := os.Stat("/dev/console")
	if err != nil {
		return "", err
	}
	id := i.Sys().(*syscall.Stat_t).Uid
	if id < 501 {
		return "", errors.New("请从登录用户的本机控制台运行安装器")
	}
	return strconv.Itoa(int(id)), nil
}
func jobData(r receipt, accounts []account) []byte {
	// All substitutions are numeric IDs or a validated hex release identifier.
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s/qv2ray-tund</string><string>--owner-uid</string><string>%s</string><string>--core-uid</string><string>%d</string><string>--core-gid</string><string>%d</string><string>--dns-uid</string><string>%d</string><string>--dns-gid</string><string>%d</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>AbandonProcessGroup</key><false/></dict></plist>`, label, release(r.Release), r.Owner, accounts[0].ID, accounts[0].ID, accounts[1].ID, accounts[1].ID))
}

type account struct {
	Name                string
	ID                  int
	UserUUID, GroupUUID string
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func ds(args ...string) (string, error) {
	return command(nil, "/usr/bin/dscl", append([]string{"."}, args...)...)
}
func validateExclusiveAccounts(records []account) error {
	// A previously reserved UID or primary group might have been reused
	// since an interrupted setup. Avoid granting the PF exception to it.
	owners := map[string]string{}
	for _, a := range records {
		owners[strconv.Itoa(a.ID)] = a.Name
	}
	for _, attr := range [][]string{{"/Users", "UniqueID"}, {"/Users", "PrimaryGroupID"}, {"/Groups", "PrimaryGroupID"}} {
		out, e := ds("-list", attr[0], attr[1])
		if e != nil {
			return e
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if name, ok := owners[fields[len(fields)-1]]; ok && fields[0] != name {
				return errors.New("AIO service identity is shared by another account")
			}
		}
	}

	return nil
}
func accounts(create bool) ([]account, error) {
	var records []account
	err := load("accounts.json", &records)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, nil
		}
		used := map[int]bool{}
		for _, attr := range [][]string{{"/Users", "UniqueID"}, {"/Users", "PrimaryGroupID"}, {"/Groups", "PrimaryGroupID"}} {
			out, e := ds("-list", attr[0], attr[1])
			if e != nil {
				return nil, e
			}
			for _, line := range strings.Split(out, "\n") {
				f := strings.Fields(line)
				if len(f) == 0 {
					continue
				}
				if f[0] == "_qvaio_core" || f[0] == "_qvaio_dns" {
					return nil, errors.New("AIO service account name already in use")
				}
				n, e := strconv.Atoi(f[len(f)-1])
				if e == nil {
					used[n] = true
				}
			}
		}
		n := 499
		for _, name := range []string{"_qvaio_core", "_qvaio_dns"} {
			for n > 400 && used[n] {
				n--
			}
			if n <= 400 {
				return nil, errors.New("no available service IDs")
			}
			records = append(records, account{name, n, uuid(), uuid()})
			n--
		}
		err = save("accounts.json", records)
	}
	if err != nil {
		return nil, err
	}
	if len(records) != 2 {
		return nil, errors.New("invalid account receipt")
	}
	if err := validateExclusiveAccounts(records); err != nil {
		return nil, err
	}
	for _, a := range records {
		id := strconv.Itoa(a.ID)
		paths := []string{"/Groups/" + a.Name, "/Users/" + a.Name}
		ids := []string{a.GroupUUID, a.UserUUID}
		if !create {
			paths[0], paths[1] = paths[1], paths[0]
			ids[0], ids[1] = ids[1], ids[0]
		}
		for i, path := range paths {
			out, e := ds("-read", path, "GeneratedUID")
			if e != nil {
				if !strings.Contains(out+e.Error(), "eDSRecordNotFound") {
					return nil, e
				}
				if !create {
					continue
				}
				if _, e = ds("-create", path, "GeneratedUID", ids[i]); e != nil {
					return nil, e
				}
			} else if !strings.EqualFold(strings.TrimSpace(out), "GeneratedUID: "+ids[i]) {
				return nil, errors.New("service account ownership changed")
			}
			if !create {
				if _, e = ds("-delete", path); e != nil {
					return nil, e
				}
				continue
			}
			attrs := [][2]string{{"PrimaryGroupID", id}, {"Password", "*"}}
			if strings.HasPrefix(path, "/Users/") {
				attrs = append(attrs, [2]string{"UniqueID", id}, [2]string{"UserShell", "/usr/bin/false"}, [2]string{"NFSHomeDirectory", "/var/empty"}, [2]string{"IsHidden", "1"})
			}
			for _, attr := range attrs {
				if _, e = ds("-create", path, attr[0], attr[1]); e != nil {
					return nil, e
				}
			}
		}
		if create {
			u, e := user.Lookup(a.Name)
			if e != nil || u.Uid != id || u.Gid != id {
				return nil, errors.New("service identity verification failed")
			}
		}
	}
	if !create {
		return nil, remove(base + "/accounts.json")
	}
	return records, nil
}

type transaction struct {
	Old           receipt
	PreviousPlist []byte
	Running       bool
	HadPF         bool
}

func restore(t transaction) error {
	if err := stop(); err != nil {
		return err
	}
	if len(t.PreviousPlist) > 0 {
		if err := atomic(plist, t.PreviousPlist, 0644); err != nil {
			return err
		}
	} else if err := remove(plist); err != nil {
		return err
	}
	if !t.HadPF && !absent(base+"/pf.before") {
		if err := changePF(false); err != nil {
			return err
		}
		if err := remove(base + "/pf.before"); err != nil {
			return err
		}
	}
	if len(t.PreviousPlist) == 0 {
		if _, err := serviceAccounts(false); err != nil {
			return err
		}
	}
	if t.Old.Release != "" {
		if err := switchCurrent(t.Old.Release); err != nil {
			return err
		}
		if t.Running {
			if err := run("/bin/launchctl", "bootstrap", "system", plist); err != nil {
				return err
			}
			if err := serviceReady(t.Old.Release); err != nil {
				return err
			}
		}
		if err := save("install.json", t.Old); err != nil {
			return err
		}
	} else {
		if err := appLinks(false); err != nil {
			return err
		}
		if err := remove(base + "/current"); err != nil {
			return err
		}
		if err := remove(base + "/install.json"); err != nil {
			return err
		}
	}
	return remove(base + "/transaction.json")
}
func checkLinks() error {
	for _, name := range []string{gui, maintenance} {
		p := filepath.Join(applications, name)
		if absent(p) {
			continue
		}
		v, e := os.Readlink(p)
		if e != nil || v != base+"/current/"+name {
			return fmt.Errorf("请移开同名应用 %s", p)
		}
	}
	return nil
}
func checkStoppedGUI() error {
	_, err := command(nil, "/usr/bin/pgrep", "-x", "qv2ray-aio")
	var ex *exec.ExitError
	if errors.As(err, &ex) && ex.ExitCode() == 1 {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("请先退出 Qv2ray AIO")
}
func install() error {
	if !validID.MatchString(releaseID) {
		return errors.New("invalid installer build")
	}
	dir := release(releaseID)
	owner, err := resolveOwner()
	if err != nil {
		return err
	}
	if err = checkRoot(dir); err != nil {
		return err
	}
	if err = checkStoppedGUI(); err != nil {
		return err
	}
	if err = checkLinks(); err != nil {
		return err
	}
	if err = inactive(); err != nil {
		return err
	}
	if !absent(base + "/transaction.json") {
		var pending transaction
		if err = load("transaction.json", &pending); err != nil {
			return err
		}
		if err = restore(pending); err != nil {
			return err
		}
	}
	var old receipt
	err = load("install.json", &old)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if old.Release != "" && (!validID.MatchString(old.Release) || old.Owner != owner) {
		return errors.New("existing AIO belongs to another login or has an invalid receipt")
	}
	if err = run("/usr/bin/codesign", "--verify", "--deep", "--strict", dir+"/"+gui); err != nil {
		return err
	}
	for _, exe := range []string{dir + "/qv2ray-tund", dir + "/" + gui + "/Contents/Resources/vcore/xray"} {
		if err = checkRoot(exe); err != nil {
			return err
		}
		if err = run("/usr/bin/codesign", "--verify", exe); err != nil {
			return err
		}
	}
	t := transaction{Old: old}
	recovered := false
	if !absent(plist) {
		t.PreviousPlist, err = os.ReadFile(plist)
		if err != nil {
			return err
		}
		if len(t.PreviousPlist) == 0 {
			return errors.New("现有 LaunchDaemon 配置为空，无法核验归属")
		}
	}
	t.Running, err = loaded()
	if err != nil {
		return err
	}
	if t.Running && len(t.PreviousPlist) == 0 {
		return errors.New("unmanaged AIO service is running")
	}
	if len(t.PreviousPlist) > 0 && (old.Release == "" || absent(base+"/accounts.json") || absent(base+"/pf.before")) {
		if t.Running && old.Release == "" {
			return errors.New("缺少安装记录且同名系统服务仍在运行，无法确认其归属")
		}
		previous, ids, baseline, e := inspectResidue(owner, t.PreviousPlist)
		if e != nil {
			return fmt.Errorf("无法核验上次 AIO 安装的残留：%w", e)
		}
		if old.Release != "" && old.Release != previous {
			return errors.New("安装记录与残留服务版本不一致")
		}
		if e = restoreEvidence(ids, baseline); e != nil {
			return e
		}
		recovered = true
	}
	t.HadPF = !absent(base + "/pf.before")
	if err = save("transaction.json", t); err != nil {
		return err
	}
	rollback := func(cause error) error { return errors.Join(cause, restore(t)) }
	if err = stop(); err != nil {
		return rollback(err)
	}
	if err = inactive(); err != nil {
		// The user enabled protection between preflight and bootout. Resume the
		// original job with its existing intent rather than releasing protection.
		if t.Running {
			if e := run("/bin/launchctl", "bootstrap", "system", plist); e != nil {
				return errors.Join(err, e)
			}
		}
		return errors.Join(err, remove(base+"/transaction.json"))
	}
	next := receipt{Release: releaseID, Owner: owner}
	boot, err := tun.BootID()
	if err != nil {
		return rollback(err)
	}
	configure := func() error {
		if e := changePF(true); e != nil {
			return e
		}
		ids, e := serviceAccounts(true)
		if e != nil {
			return e
		}
		if e = checkCore(ids[0].ID); e != nil {
			return e
		}
		if e = atomic(plist, jobData(next, ids), 0644); e != nil {
			return e
		}
		if !t.HadPF || (recovered && !t.Running) || strings.EqualFold(old.PendingBoot, boot) {
			next.PendingBoot = boot
			return nil
		}
		if e = run("/bin/launchctl", "bootstrap", "system", plist); e != nil {
			return e
		}
		return serviceReady(releaseID)
	}
	if err = configure(); err != nil {
		if len(t.PreviousPlist) > 0 {
			return rollback(err)
		}
		// An unsuccessful first TUN setup leaves the ordinary core usable.
		if cleanup := restore(t); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		if err2 := save("transaction.json", t); err2 != nil {
			return err2
		}
		next.Problem = "TUN 安装待修复：" + err.Error()
	}
	if err = switchCurrent(releaseID); err != nil {
		return rollback(err)
	}
	if err = appLinks(true); err != nil {
		return rollback(err)
	}
	if next.Problem != "" {
		fmt.Println(next.Problem)
	} else if next.PendingBoot != "" {
		fmt.Println("普通代理已就绪，TUN 待重启。")
	}
	if err = save("install.json", next); err != nil {
		return rollback(err)
	}
	return remove(base + "/transaction.json")
}

// Publish only a payload extracted by Installer into our protected staging
// directory. Keep the previous copy until configuration has committed.
func deploy() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	if !validID.MatchString(releaseID) || filepath.Dir(dir) != base || !strings.HasPrefix(filepath.Base(dir), ".stage.") {
		return errors.New("invalid installer staging path")
	}
	if err = checkRoot(exe); err != nil {
		return err
	}
	if err = checkStoppedGUI(); err != nil {
		return err
	}
	if err = inactive(); err != nil {
		return err
	}
	target := release(releaseID)
	backup := target + ".repair"
	if !absent(backup) {
		// Both names can exist after a power loss during a same-build repair.
		// A fresh installer payload is present in dir and protection is idle.
		if err = checkRoot(backup); err != nil {
			return err
		}
		if err = os.RemoveAll(target); err != nil {
			return err
		}
		if err = os.Rename(backup, target); err != nil {
			return err
		}
	}
	existed := !absent(target)
	if existed {
		if err = os.Rename(target, backup); err != nil {
			return err
		}
	}
	if err = os.Rename(dir, target); err != nil {
		if existed {
			return errors.Join(err, os.Rename(backup, target))
		}
		return err
	}
	if err = install(); err != nil {
		if e := os.Rename(target, dir); e != nil {
			return errors.Join(err, e)
		}
		if existed {
			return errors.Join(err, os.Rename(backup, target))
		}
		return err
	}
	if existed {
		return os.RemoveAll(backup)
	}
	return nil
}

func maintain(action string) error {
	if err := checkRoot(base); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("请使用 macOS 安装器或 AIO 维护工具授权")
	}
	lock, err := os.OpenFile(base+"/maintenance.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("另一项 AIO 维护操作正在执行")
	}
	return performAction(action)
}
func performAction(action string) error {
	var err error
	if action == "deploy" {
		return deploy()
	}
	if action == "install" || action == "repair" {
		return install()
	}
	if action != "recover" && action != "uninstall" {
		return errors.New("unknown maintenance action")
	}
	if action == "uninstall" {
		if err = checkStoppedGUI(); err != nil {
			return err
		}
		if err = checkLinks(); err != nil {
			return err
		}
	}
	var state receipt
	if err = load("install.json", &state); err != nil {
		return err
	}
	if !validID.MatchString(state.Release) {
		return errors.New("invalid release receipt")
	}
	if err = stop(); err != nil {
		return err
	}
	if !absent(plist) {
		if err = run(release(state.Release)+"/qv2ray-tund", "--release-after-stop"); err != nil {
			return err
		}
	}
	if action == "recover" {
		state.Problem = "TUN 已应急解除。需要再次使用时请打开维护工具修复。"
		return save("install.json", state)
	}
	if !absent(base + "/pf.before") {
		if err = changePF(false); err != nil {
			return err
		}
	}
	if err = remove(plist); err != nil {
		return err
	}
	if _, err = serviceAccounts(false); err != nil {
		return err
	}
	if err = appLinks(false); err != nil {
		return err
	}
	// Release contents are private to this product. Remove only its known files.
	for _, name := range []string{"current", "install.json", "pf.before", "transaction.json"} {
		if err = remove(base + "/" + name); err != nil {
			return err
		}
	}
	if err = os.RemoveAll(base + "/releases"); err != nil {
		return err
	}
	return nil
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected install, repair, recover, or uninstall")
		os.Exit(2)
	}
	if err := maintain(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

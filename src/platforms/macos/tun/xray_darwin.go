package tun

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var xrayExecutable = "/usr/local/libexec/qv2ray-tun/xray"

// Xray runs under a dedicated identity. The service provides typed configuration
// on stdin and passes only its owned utun descriptor to the child.
type Xray struct {
	identity syscall.Credential
}

func NewXray(ctx context.Context, uid, gid uint32) (*Xray, error) {
	if os.Geteuid() != 0 || uid < 100 || gid == 0 {
		return nil, errors.New("Xray requires a dedicated unprivileged service identity")
	}
	for path := xrayExecutable; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("the installed Xray path must be controlled by root")
		}
		if path == xrayExecutable {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 ||
				info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				return nil, errors.New("the installed Xray must be a regular executable")
			}
		} else if !info.IsDir() {
			return nil, errors.New("the installed Xray path must not cross a symlink")
		}
		if path == "/" {
			break
		}
	}
	core := &Xray{identity: syscall.Credential{Uid: uid, Gid: gid}}
	command := exec.CommandContext(ctx, xrayExecutable, "version")
	core.configureCommand(command)
	result, err := command.Output()
	if err != nil {
		return nil, errors.New("could not read the installed Xray version")
	}
	fields := strings.Fields(string(result))
	if len(fields) < 2 || fields[0] != "Xray" || fields[1] != XrayVersion {
		return nil, errors.New("the installed Xray does not match the TUN version")
	}
	return core, nil
}

func (x *Xray) configureCommand(command *exec.Cmd) {
	command.Dir = "/var/empty"
	command.Env = []string{"HOME=/var/empty", "PATH=/usr/bin:/bin"}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &x.identity}
	command.WaitDelay = time.Second
}

func (x *Xray) Validate(ctx context.Context, configuration []byte) error {
	command := exec.CommandContext(ctx, xrayExecutable, "run", "-test", "-c", "stdin:")
	x.configureCommand(command)
	command.Stdin = bytes.NewReader(configuration)
	if err := command.Run(); err != nil {
		return errors.New("Xray did not accept the generated TUN configuration")
	}
	return nil
}

type XrayProcess struct {
	process *os.Process
	done    chan struct{}
}

func (x *Xray) Start(configuration []byte, device *os.File, onExit func(), report func(string, string)) (*XrayProcess, error) {
	if device == nil || onExit == nil {
		return nil, errors.New("TUN requires a device and a child exit handler")
	}
	command := exec.Command(xrayExecutable, "run", "-c", "stdin:")
	x.configureCommand(command)
	command.Stdin = bytes.NewReader(configuration)
	diagnostics := &coreDiagnostics{report: report}
	command.Stdout, command.Stderr = diagnostics, diagnostics
	command.ExtraFiles = []*os.File{device}
	command.Env = append(command.Env, "XRAY_TUN_FD=3")
	if err := command.Start(); err != nil {
		return nil, errors.New("could not start the installed Xray")
	}
	core := &XrayProcess{process: command.Process, done: make(chan struct{})}
	go func() {
		_ = command.Wait()
		close(core.done)
		onExit()
	}()
	return core, nil
}

func (p *XrayProcess) Done() <-chan struct{} { return p.done }

func (p *XrayProcess) Stop(ctx context.Context) error {
	if err := p.process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	grace := time.NewTimer(2 * time.Second)
	defer grace.Stop()
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
	case <-grace.C:
	}
	if err := p.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

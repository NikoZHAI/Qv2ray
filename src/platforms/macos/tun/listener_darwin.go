package tun

/*
#include <sys/types.h>
#include <unistd.h>
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

func BootID() (string, error) {
	value, err := syscall.Sysctl("kern.bootsessionuuid")
	if err == nil && value == "" {
		err = errors.New("the macOS boot session identifier is missing")
	}
	return value, err
}

func controlDirectory() (string, error) {
	directory := filepath.Dir(SocketPath)
	if err := os.Mkdir(directory, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || !info.IsDir() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return "", errors.New("the TUN socket directory must be controlled by root")
	}
	return directory, nil
}

func (j *Journal) EnableProtectionMarker() error {
	directory, err := controlDirectory()
	if err != nil {
		return err
	}
	j.marker = filepath.Join(directory, "protection-pending")
	return nil
}

// RemoveStoppedControlSocket removes the socket left by an interrupted helper.
// The caller holds the daemon lock and has verified release before calling it.
func RemoveStoppedControlSocket() error {
	info, err := os.Lstat(SocketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("the TUN control path does not contain a socket")
	}
	return os.Remove(SocketPath)
}

// ServeLocal opens the socket created under the root-managed service path.
// The UID is the administrative installer's selected account.
func (s *Session) ServeLocal(ctx context.Context, ownerUID int) error {
	if os.Geteuid() != 0 || ownerUID <= 0 || uint64(ownerUID) > uint64(^uint32(0)) {
		return errors.New("the TUN listener requires a privileged service and an unprivileged owner")
	}
	directory, err := controlDirectory()
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(directory, "service.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another TUN service is active")
	}
	if old, err := os.Lstat(SocketPath); err == nil {
		stat, ok := old.Sys().(*syscall.Stat_t)
		if !ok || old.Mode()&os.ModeSocket == 0 || (stat.Uid != 0 && stat.Uid != uint32(ownerUID)) {
			return errors.New("the TUN control path is occupied")
		}
		if err := os.Remove(SocketPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(SocketPath, 0600); err != nil {
		return err
	}
	if err := os.Chown(SocketPath, ownerUID, -1); err != nil {
		return err
	}
	service, cancel := context.WithCancel(ctx)
	var clients sync.WaitGroup
	stop := context.AfterFunc(service, func() { _ = listener.Close() })
	defer func() {
		cancel()
		clients.Wait()
		stop()
	}()
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid, err := peerUID(conn)
		if err != nil || (uid != 0 && uid != uint32(ownerUID)) {
			_ = conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			clients.Add(1)
			go func(conn *net.UnixConn, uid uint32) {
				defer clients.Done()
				defer func() { <-slots }()
				s.Serve(service, conn, uid, uint32(ownerUID))
			}(conn, uid)
		default:
			_ = conn.Close()
		}
	}
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	socket, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid C.uid_t
	var group C.gid_t
	var peerErr error
	err = socket.Control(func(descriptor uintptr) {
		if result, err := C.getpeereid(C.int(descriptor), &uid, &group); result != 0 {
			peerErr = err
			if peerErr == nil {
				peerErr = errors.New("could not authenticate the local TUN client")
			}
		}
	})
	return uint32(uid), errors.Join(err, peerErr)
}

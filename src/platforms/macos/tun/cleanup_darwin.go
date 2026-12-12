package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type tunnelResources struct {
	BootID     string
	Interface  string
	DNSAddress netip.Addr
}

func (j *Journal) recordTunnelResources(name string, resolver netip.Addr) error {
	return writeJournalValue(filepath.Join(j.directory, "tunnel.json"), tunnelResources{
		BootID: j.bootID, Interface: name, DNSAddress: resolver,
	})
}

// VerifyTunnelCleanup waits for macOS to remove the previous utun (and its
// interface routes) and temporary resolver. These may outlive a killed helper
// briefly while launchd and configd finish process cleanup.
func (j *Journal) VerifyTunnelCleanup(ctx context.Context) error {
	path := filepath.Join(j.directory, "tunnel.json")
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	const limit = 4096
	if err != nil || !info.Mode().IsRegular() || !isPrivate(info) || info.Size() > limit {
		return errors.New("unexpected tunnel cleanup record owner, mode or size")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	var resources tunnelResources
	if err != nil || len(data) > limit || decodeStrict(data, &resources) != nil ||
		resources.BootID == "" || !utunName.MatchString(resources.Interface) || !resources.DNSAddress.Is4() {
		return errors.New("invalid tunnel cleanup record")
	}

	if resources.BootID == j.bootID {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			interfaces, interfaceErr := net.Interfaces()
			present := false
			for _, iface := range interfaces {
				if iface.Name == resources.Interface {
					present = true
					break
				}
			}
			if interfaceErr == nil && !present {
				output, err := macCommand(ctx, "/usr/sbin/scutil", "--dns")
				if err == nil && !hasResolverAddress(output, resources.DNSAddress) {
					break
				}
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return errors.New("could not verify removal of the previous TUN interface and DNS")
			}
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(j.directory)
}

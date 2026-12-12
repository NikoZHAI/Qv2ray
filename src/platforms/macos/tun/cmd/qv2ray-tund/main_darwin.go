package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Qv2ray/Qv2ray/src/platforms/macos/tun"
)

var runtimeDirectory = "/var/run/qv2ray-tun-state"

func run(args []string) error {
	options := flag.NewFlagSet("qv2ray-tund", flag.ContinueOnError)
	owner := options.Uint("owner-uid", 0, "local login user allowed to manage TUN")
	coreUID := options.Uint("core-uid", 0, "dedicated Xray service user")
	coreGID := options.Uint("core-gid", 0, "dedicated Xray service group")
	dnsUID := options.Uint("dns-uid", 0, "dedicated node resolver service user")
	dnsGID := options.Uint("dns-gid", 0, "dedicated node resolver service group")
	probe := options.String("probe-host", "example.com", "public DNS probe domain")
	capture := options.String("capture-prefixes", "", "comma-separated limited-route test prefixes")
	recover := options.Bool("release-after-stop", false, "release a stopped service's protection from the local console")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 || os.Geteuid() != 0 {
		return errors.New("the TUN service requires the system launchd job or an administrator at the console")
	}
	var prefixes []netip.Prefix
	if *capture != "" {
		for _, value := range strings.Split(*capture, ",") {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
				return errors.New("invalid limited-route prefix")
			}
			prefixes = append(prefixes, prefix)
		}
	}

	if err := os.Mkdir(runtimeDirectory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	boot, err := tun.BootID()
	if err != nil {
		return err
	}
	journal, err := tun.OpenJournal(runtimeDirectory, boot)
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(runtimeDirectory, "daemon.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("the TUN launchd service is running")
	}
	if err := journal.EnableProtectionMarker(); err != nil {
		return err
	}
	filter, err := tun.OpenPFGuard(journal)
	if err != nil {
		return err
	}
	if *recover {
		// The caller stops the launchd job before this entry point. The job
		// drops its temporary resolver and all its utun descriptors on exit.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := journal.VerifyTunnelCleanup(ctx); err != nil {
			return err
		}
		if err := filter.Release(ctx); err != nil {
			return err
		}
		if err := journal.Clear(); err != nil {
			return err
		}
		return tun.RemoveStoppedControlSocket()
	}

	for _, id := range []uint{*owner, *coreUID, *coreGID, *dnsUID, *dnsGID} {
		if id < 100 || uint64(id) > uint64(^uint32(0)) {
			return errors.New("configure the login UID and dedicated service identities in the launchd job")
		}
	}
	if *owner == *coreUID || *owner == *dnsUID || *coreUID == *dnsUID {
		return errors.New("the login user, Xray and bootstrap resolver must have different UIDs")
	}
	ctx, cancelService := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelService()
	initCtx, cancelInit := context.WithTimeout(ctx, 10*time.Second)
	xray, err := tun.NewXray(initCtx, uint32(*coreUID), uint32(*coreGID))
	cancelInit()
	if err != nil {
		// PF and DNS cleanup still need an accessible control socket.
		log.Printf("TUN core unavailable: %v", err)
	}
	var session *tun.Session
	platform, err := tun.NewDarwinPlatform(filter, journal, xray, uint32(*dnsUID), uint32(*dnsGID), prefixes, *probe, func(generation uint64) {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		session.CoreExited(cleanup, generation)
	})
	if err != nil {
		return err
	}
	session = tun.NewSession(platform, journal)
	var readinessLock sync.Mutex
	var checked time.Time
	var readiness string
	session.SetInstallationCheck(func() string {
		readinessLock.Lock()
		defer readinessLock.Unlock()
		if time.Since(checked) < 30*time.Second {
			return readiness
		}
		checked = time.Now()
		readiness = ""
		if xray == nil {
			readiness = "Xray version or installation is invalid"
			return readiness
		}
		probe, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := filter.CheckAttachment(probe); err != nil {
			readiness = err.Error()
			return readiness
		}
		return ""
	})
	intent, err := journal.Load()
	if err == nil && intent == nil && !filter.HasRecoveryRecord() {
		cleanup, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = journal.VerifyTunnelCleanup(cleanup)
		cancel()
	}
	if err != nil || intent != nil || filter.HasRecoveryRecord() {
		if markerErr := journal.MarkProtectionPending(); markerErr != nil {
			return markerErr
		}
	} else if err := journal.ClearProtectionMarker(); err != nil {
		return err
	}
	if err != nil {
		log.Printf("could not verify TUN recovery records: %v", err)
		session.RequireRecovery("The previous TUN session needs recovery. Disable TUN to clear its protection.")
	} else if intent != nil {
		restore, cancel := context.WithTimeout(ctx, 25*time.Second)
		err := session.Recover(restore, *intent)
		cancel()
		if err != nil {
			log.Printf("could not restore TUN: %s", session.Status().Message)
		}
	} else if filter.HasRecoveryRecord() {
		session.RequireRecovery("TUN protection may still be active. Disable TUN before reconnecting.")
	}
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		tun.MonitorNetwork(ctx, session, func(error) { log.Printf("TUN reconciliation: %s", session.Status().Message) })
	}()
	listenerError := session.ServeLocal(ctx, int(*owner))
	cancelService()
	<-monitorDone
	cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(listenerError, session.Shutdown(cleanup))
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

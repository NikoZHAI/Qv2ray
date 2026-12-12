package tun

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <stdint.h>
#include <stdlib.h>
#include <SystemConfiguration/SystemConfiguration.h>

static uintptr_t qv_install_dns(const char *address) {
    uintptr_t result = 0;
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Qv2ray TUN resolver"), NULL, NULL);
    CFUUIDRef uuid = CFUUIDCreate(NULL);
    CFStringRef service = uuid != NULL ? CFUUIDCreateString(NULL, uuid) : NULL;
    CFStringRef key = service != NULL
        ? SCDynamicStoreKeyCreateNetworkServiceEntity(NULL, kSCDynamicStoreDomainState, service, kSCEntNetDNS)
        : NULL;
    CFStringRef server = CFStringCreateWithCString(NULL, address, kCFStringEncodingASCII);
    int order = 1;
    CFNumberRef orderValue = CFNumberCreate(NULL, kCFNumberIntType, &order);
    CFStringRef domain = CFSTR("");
    CFArrayRef servers = NULL, matches = NULL, orders = NULL;
    CFDictionaryRef configuration = NULL;
    if (store == NULL || key == NULL || server == NULL || orderValue == NULL) {
        goto finish;
    }
    servers = CFArrayCreate(NULL, (const void **)&server, 1, &kCFTypeArrayCallBacks);
    matches = CFArrayCreate(NULL, (const void **)&domain, 1, &kCFTypeArrayCallBacks);
    orders = CFArrayCreate(NULL, (const void **)&orderValue, 1, &kCFTypeArrayCallBacks);
    if (servers == NULL || matches == NULL || orders == NULL) {
        goto finish;
    }
    const void *keys[] = {kSCPropNetDNSServerAddresses, kSCPropNetDNSSupplementalMatchDomains,
                          kSCPropNetDNSSupplementalMatchOrders};
    const void *values[] = {servers, matches, orders};
    configuration = CFDictionaryCreate(NULL, keys, values, 3,
                                       &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (configuration != NULL && SCDynamicStoreAddTemporaryValue(store, key, configuration)) {
        result = (uintptr_t)store;
        store = NULL;
    }

finish:
    if (configuration != NULL) CFRelease(configuration);
    if (orders != NULL) CFRelease(orders);
    if (matches != NULL) CFRelease(matches);
    if (servers != NULL) CFRelease(servers);
    if (orderValue != NULL) CFRelease(orderValue);
    if (server != NULL) CFRelease(server);
    if (key != NULL) CFRelease(key);
    if (service != NULL) CFRelease(service);
    if (uuid != NULL) CFRelease(uuid);
    if (store != NULL) CFRelease(store);
    return result;
}

static void qv_remove_dns(uintptr_t session) {
    CFRelease((SCDynamicStoreRef)session);
}
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
	"unsafe"
)

type ResolverLease struct {
	session C.uintptr_t
	address netip.Addr
}

// InstallResolver owns an isolated temporary Dynamic Store entry. It leaves
// existing DNS entries untouched, including other services' scoped entries.
func InstallResolver(address netip.Addr) (*ResolverLease, error) {
	if !address.Is4() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
		return nil, errors.New("invalid TUN resolver address")
	}
	value := C.CString(address.String())
	defer C.free(unsafe.Pointer(value))
	session := C.qv_install_dns(value)
	if session == 0 {
		return nil, errors.New("could not publish the temporary macOS DNS resolver")
	}
	return &ResolverLease{session: session, address: address}, nil
}

func (r *ResolverLease) Close(ctx context.Context) error {
	if r.session != 0 {
		C.qv_remove_dns(r.session)
		r.session = 0
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		output, err := macCommand(ctx, "/usr/sbin/scutil", "--dns")
		if err == nil && !hasResolverAddress(output, r.address) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("macOS still reports the tunnel resolver or its removal could not be verified")
		case <-ticker.C:
		}
	}
}

var errResolverNotPrimary = errors.New("macOS did not select the TUN resolver as its primary resolver")
var errResolverNoAnswer = errors.New("the TUN resolver did not answer the startup query")

// Verify waits for configd to rank the tunnel resolver first and queries that
// endpoint directly, so an existing system cache cannot satisfy the probe.
func (r *ResolverLease) Verify(ctx context.Context, probeHost string) error {
	if !validHost(probeHost) {
		return errors.New("invalid DNS probe domain")
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		output, err := macCommand(ctx, "/usr/sbin/scutil", "--dns")
		if err == nil && primaryResolver(output, r.address) {
			break
		}
		select {
		case <-ctx.Done():
			return errResolverNotPrimary
		case <-ticker.C:
		}
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(r.address.String(), "53"))
		},
	}
	name := strings.TrimSuffix(probeHost, ".") + "."
	addresses, err := resolver.LookupNetIP(ctx, "ip4", name)
	if err != nil || len(addresses) == 0 {
		return errResolverNoAnswer
	}
	return nil
}

func primaryResolver(output string, want netip.Addr) bool {
	unscoped := false
	found := false
	var servers []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "DNS configuration" {
			unscoped = true
			continue
		}
		if strings.HasPrefix(line, "DNS configuration") {
			break
		}
		if !unscoped {
			continue
		}
		if line == "resolver #1" && !found {
			found = true
			continue
		}
		if !found {
			continue
		}
		if strings.HasPrefix(line, "resolver #") {
			break
		}
		if strings.HasPrefix(line, "nameserver[") {
			_, address, _ := strings.Cut(line, ":")
			servers = append(servers, strings.TrimSpace(address))
		}
	}
	return len(servers) == 1 && servers[0] == want.String()
}

func hasResolverAddress(output string, want netip.Addr) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "nameserver[") {
			_, address, _ := strings.Cut(line, ":")
			if strings.TrimSpace(address) == want.String() {
				return true
			}
		}
	}
	return false
}

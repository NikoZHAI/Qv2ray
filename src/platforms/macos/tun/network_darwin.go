package tun

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <net/if.h>
#include <SystemConfiguration/SystemConfiguration.h>

// Copy a service's interface name while holding only this dynamic-store session.
static int qv_primary_interface(SCDynamicStoreRef store, CFStringRef key,
                                char *name, CFIndex capacity) {
    CFPropertyListRef value = SCDynamicStoreCopyValue(store, key);
    if (value == NULL) {
        return SCError() == kSCStatusNoKey ? 0 : -1;
    }
    int result = -1;
    if (CFGetTypeID(value) == CFDictionaryGetTypeID()) {
        CFStringRef interface = CFDictionaryGetValue(value, kSCPropNetPrimaryInterface);
        if (interface != NULL && CFGetTypeID(interface) == CFStringGetTypeID() &&
            CFStringGetCString(interface, name, capacity, kCFStringEncodingUTF8)) {
            result = 1;
        }
    }
    CFRelease(value);
    return result;
}

static int qv_physical_network(char *v4, char *v6) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Qv2ray TUN network"), NULL, NULL);
    if (store == NULL) {
        return -1;
    }
    int v4result = qv_primary_interface(store, CFSTR("State:/Network/Global/IPv4"), v4, IFNAMSIZ);
    int v6result = qv_primary_interface(store, CFSTR("State:/Network/Global/IPv6"), v6, IFNAMSIZ);
    CFRelease(store);
    if (v4result < 0 || v6result < 0) {
        return -1;
    }
    return v4result + v6result;
}
*/
import "C"

import (
	"errors"
	"net"
	"net/netip"
	"slices"
)

type PhysicalNetwork struct {
	Name      string
	Index     int
	IPv4      bool
	IPv6      bool
	Addresses []netip.Prefix
	LAN       []netip.Prefix
}

func networkControlInterfaces() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, iface := range interfaces {
		if physicalName.MatchString(iface.Name) {
			names = append(names, iface.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// DiscoverPhysicalNetwork uses SystemConfiguration rather than an unscoped
// route lookup, which can return our own tunnel while it owns public routes.
func DiscoverPhysicalNetwork() (PhysicalNetwork, error) {
	var v4, v6 [C.IFNAMSIZ]C.char
	if C.qv_physical_network(&v4[0], &v6[0]) < 0 {
		return PhysicalNetwork{}, errors.New("could not identify the macOS primary network")
	}
	ipv4, ipv6 := C.GoString(&v4[0]), C.GoString(&v6[0])
	name := ipv4
	if name == "" {
		name = ipv6
	}
	if !physicalName.MatchString(name) || (ipv4 != "" && ipv6 != "" && ipv4 != ipv6) {
		return PhysicalNetwork{}, errors.New("TUN requires a single physical primary interface for the active IP families")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return PhysicalNetwork{}, errors.New("the physical network interface is unavailable")
	}
	addresses, err := interfacePrefixes(iface)
	if err != nil {
		return PhysicalNetwork{}, err
	}
	lan := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		if address.Bits() > 0 && (address.Addr().IsGlobalUnicast() || address.Addr().IsLinkLocalUnicast()) {
			lan = append(lan, address.Masked())
		}
	}
	return PhysicalNetwork{
		Name: name, Index: iface.Index, IPv4: ipv4 != "", IPv6: ipv6 != "",
		Addresses: addresses, LAN: sortedPrefixes(lan),
	}, nil
}

func interfacePrefixes(iface *net.Interface) ([]netip.Prefix, error) {
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(network.IP)
		bits, width := network.Mask.Size()
		ip = ip.Unmap()
		if ok && width == ip.BitLen() {
			prefixes = append(prefixes, netip.PrefixFrom(ip, bits))
		}
	}
	return sortedPrefixes(prefixes), nil
}

func sortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(prefixes)
}

package tun

/*
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// NET_RT_IFLIST2 provides 64-bit counters. getifaddrs' if_data wraps at
// 4 GiB, which is common for a long-running desktop tunnel.
static int interface_bytes(unsigned int index, uint64_t *up, uint64_t *down) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, (int)index};
    size_t len = 0;
    if (!index || sysctl(mib, 6, NULL, &len, NULL, 0) || !len) return 0;
    char *data = malloc(len);
    if (!data) return 0;
    int ok = 0;
    if (sysctl(mib, 6, data, &len, NULL, 0) == 0) {
        for (size_t pos = 0; len-pos >= 4;) {
            struct if_msghdr2 msg = {0};
            memcpy(&msg, data+pos, len-pos < sizeof(msg) ? len-pos : sizeof(msg));
            if (msg.ifm_msglen < 4 || msg.ifm_msglen > len-pos) break;
            if (msg.ifm_type == RTM_IFINFO2 && msg.ifm_index == index && msg.ifm_msglen >= sizeof(msg)) {
                *up = msg.ifm_data.ifi_obytes;
                *down = msg.ifm_data.ifi_ibytes;
                ok = 1;
                break;
            }
            pos += msg.ifm_msglen;
        }
    }
    free(data);
    return ok;
}
*/
import "C"

import (
	"errors"
	"net"
)

func (p *DarwinPlatform) TrafficCounters() (uint64, uint64, error) {
	if !utunName.MatchString(p.deviceName) || p.device == nil {
		return 0, 0, errors.New("no active tunnel")
	}
	iface, err := net.InterfaceByName(p.deviceName)
	if err != nil {
		return 0, 0, err
	}
	return interfaceBytes(iface.Index)
}

func interfaceBytes(index int) (uint64, uint64, error) {
	var up, down C.uint64_t
	if C.interface_bytes(C.uint(index), &up, &down) == 0 {
		return 0, 0, errors.New("interface counters unavailable")
	}
	return uint64(up), uint64(down), nil
}

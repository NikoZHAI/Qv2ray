package tun

/*
#include <errno.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <stdbool.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

// The caller holds the Go fork lock while a descriptor may lack FD_CLOEXEC.
static int qv_open_utun(char *name, socklen_t capacity) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        return -1;
    }
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    if (ioctl(fd, CTLIOCGINFO, &info) != 0) {
        goto fail;
    }
    struct sockaddr_ctl address = {0};
    address.sc_len = sizeof(address);
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    address.sc_id = info.ctl_id;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        goto fail;
    }
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &capacity) != 0) {
        goto fail;
    }
    return fd;

fail:;
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return -1;
}
*/
import "C"

import (
	"errors"
	"os"
	"syscall"
)

// OpenUTun allocates the descriptor. The adapter configures its addressing and
// routes before handing it to Xray, and closes it when releasing the interface.
func OpenUTun() (string, *os.File, error) {
	var name [C.IFNAMSIZ]C.char
	syscall.ForkLock.RLock()
	fd, err := C.qv_open_utun(&name[0], C.socklen_t(len(name)))
	if fd >= 0 {
		syscall.CloseOnExec(int(fd))
	}
	syscall.ForkLock.RUnlock()
	if fd < 0 {
		return "", nil, err
	}
	interfaceName := C.GoString(&name[0])
	if !utunName.MatchString(interfaceName) {
		_ = syscall.Close(int(fd))
		return "", nil, errors.New("macOS returned an invalid utun interface name")
	}
	return interfaceName, os.NewFile(uintptr(fd), interfaceName), nil
}

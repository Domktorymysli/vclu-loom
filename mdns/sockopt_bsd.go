//go:build darwin || freebsd || netbsd || openbsd

package mdns

import "syscall"

// setSockopts turns multicast loopback on, so other responders on this host hear us.
func setSockopts(fd uintptr, v6 bool) {
	s := int(fd)
	if v6 {
		_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 1)
		return
	}
	_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
}

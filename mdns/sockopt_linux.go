package mdns

import "syscall"

// Linux socket option numbers (uapi in.h, in6.h); not in syscall on every arch.
const (
	ipMulticastAll   = 49 // IP_MULTICAST_ALL
	ipv6MulticastAll = 29 // IPV6_MULTICAST_ALL, Linux 4.20+
)

// setSockopts turns multicast loopback on (other responders on this host must
// hear us) and, on Linux, limits the socket to the groups it joined itself,
// so each interface's socket gets that interface's packets only.
func setSockopts(fd uintptr, v6 bool) {
	s := int(fd)
	if v6 {
		_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 1)
		_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IPV6, ipv6MulticastAll, 0)
		return
	}
	_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
	_ = syscall.SetsockoptInt(s, syscall.IPPROTO_IP, ipMulticastAll, 0)
}

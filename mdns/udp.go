package mdns

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// UDPConfig selects the links of a UDPNetwork.
type UDPConfig struct {
	// Interfaces names the interfaces to use; empty means every interface that
	// is up, multicast-capable, not loopback or point-to-point, not an Apple
	// peer-to-peer link (awdl, llw), and has an address.
	Interfaces []string
	// Skip leaves out interfaces whose name starts with one of these, e.g.
	// "docker", "veth", "br-" (container links are used otherwise).
	Skip []string
	// IPv4 also joins 224.0.0.251 and announces IPv4 addresses. Matter needs
	// only IPv6 (spec 4.3), so it is off by default.
	IPv4 bool
}

// UDPNetwork is mDNS over real UDP multicast on 224.0.0.251 and ff02::fb port
// 5353, one socket per interface and family (SO_REUSEADDR, and SO_REUSEPORT
// where Go sets it, so it shares the port with the host's own responder).
type UDPNetwork struct {
	cfg  UDPConfig
	list func() ([]net.Interface, error) // net.Interfaces; replaced in tests
}

// NewUDPNetwork returns a network over the host's interfaces.
func NewUDPNetwork(cfg UDPConfig) *UDPNetwork { return &UDPNetwork{cfg: cfg, list: net.Interfaces} }

// Interfaces implements Network: IPv6 addresses (zone dropped) and, with
// IPv4 on, IPv4 addresses of each selected interface.
func (u *UDPNetwork) Interfaces() ([]Interface, error) {
	all, err := u.list()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, ni := range all {
		if len(u.cfg.Interfaces) > 0 {
			if !slices.Contains(u.cfg.Interfaces, ni.Name) {
				continue
			}
		} else if slices.ContainsFunc(u.cfg.Skip, func(p string) bool { return strings.HasPrefix(ni.Name, p) }) {
			continue
		} else if ni.Flags&net.FlagUp == 0 || ni.Flags&net.FlagMulticast == 0 ||
			ni.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
			strings.HasPrefix(ni.Name, "awdl") || strings.HasPrefix(ni.Name, "llw") {
			continue
		}
		addrs, err := ni.Addrs()
		if err != nil {
			continue
		}
		ifc := Interface{Index: ni.Index, Name: ni.Name}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap().WithZone("")
			if ip.Is6() || (u.cfg.IPv4 && ip.Is4()) {
				ifc.Addrs = append(ifc.Addrs, ip)
				ones, _ := ipn.Mask.Size()
				if pfx, err := ip.Prefix(ones); err == nil {
					ifc.Prefixes = append(ifc.Prefixes, pfx)
				}
			}
		}
		if len(ifc.Addrs) > 0 {
			out = append(out, ifc)
		}
	}
	return out, nil
}

type udpSock struct {
	c    *net.UDPConn
	v6   bool
	name string // interface name, the zone of link-local addresses
}

type udpConn struct {
	u      *UDPNetwork
	h      func(Packet)
	mu     sync.Mutex
	socks  map[int][]*udpSock
	closed bool
}

// Listen implements Network. h runs on the sockets' reader goroutines.
// Interfaces may be absent at first; Refresh joins them later.
func (u *UDPNetwork) Listen(h func(Packet)) (Conn, error) {
	ifaces, err := u.Interfaces()
	if err != nil {
		return nil, err
	}
	c := &udpConn{u: u, h: h, socks: map[int][]*udpSock{}}
	c.Refresh(ifaces)
	return c, nil
}

// Refresh opens sockets on interfaces that are new in ifaces and closes those
// of interfaces no longer there. Responder.InterfacesChanged calls it.
func (c *udpConn) Refresh(ifaces []Interface) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	keep := map[int]bool{}
	for _, ifc := range ifaces {
		keep[ifc.Index] = true
		if len(c.socks[ifc.Index]) == 0 {
			c.open(ifc)
		}
	}
	for idx, ss := range c.socks {
		if !keep[idx] {
			for _, s := range ss {
				_ = s.c.Close()
			}
			delete(c.socks, idx)
		}
	}
}

func (c *udpConn) open(ifc Interface) {
	ni, err := net.InterfaceByIndex(ifc.Index)
	if err != nil {
		return
	}
	has4 := slices.ContainsFunc(ifc.Addrs, netip.Addr.Is4)
	for _, v6 := range []bool{true, false} {
		if !v6 && !has4 {
			continue
		}
		network, group := "udp6", GroupV6
		if !v6 {
			network, group = "udp4", GroupV4
		}
		uc, err := net.ListenMulticastUDP(network, ni, net.UDPAddrFromAddrPort(netip.AddrPortFrom(group, Port)))
		if err != nil {
			continue
		}
		if raw, err := uc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) { setSockopts(fd, v6) })
		}
		s := &udpSock{c: uc, v6: v6, name: ni.Name}
		c.socks[ifc.Index] = append(c.socks[ifc.Index], s)
		go c.read(s, ifc.Index, c.h)
	}
}

// joined returns how many sockets are open.
func (c *udpConn) joined() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ss := range c.socks {
		n += len(ss)
	}
	return n
}

func (c *udpConn) read(s *udpSock, iface int, h func(Packet)) {
	buf := make([]byte, 9000) // RFC 6762 17 maximum
	for {
		n, from, err := s.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		addr := from.Addr().Unmap()
		// A link-local source names its interface; drop copies from other links.
		if z := addr.Zone(); z != "" && z != s.name {
			continue
		}
		h(Packet{Data: append([]byte(nil), buf[:n]...), From: netip.AddrPortFrom(addr, from.Port()), Iface: iface})
	}
}

func (c *udpConn) sock(iface int, v6 bool) *udpSock {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.socks[iface] {
		if s.v6 == v6 {
			return s
		}
	}
	return nil
}

// Multicast sends b to ff02::fb and, when joined, 224.0.0.251 on iface.
func (c *udpConn) Multicast(iface int, b []byte) error {
	var errs []error
	sent := false
	for _, v6 := range []bool{true, false} {
		s := c.sock(iface, v6)
		if s == nil {
			continue
		}
		to := netip.AddrPortFrom(GroupV4, Port)
		if v6 {
			to = netip.AddrPortFrom(GroupV6.WithZone(s.name), Port)
		}
		if _, err := s.c.WriteToUDPAddrPort(b, to); err != nil {
			errs = append(errs, err)
		} else {
			sent = true
		}
	}
	if !sent && len(errs) == 0 {
		return errors.New("mdns: interface not joined")
	}
	return errors.Join(errs...)
}

// Unicast sends b to one peer from the socket of its family on iface.
func (c *udpConn) Unicast(iface int, to netip.AddrPort, b []byte) error {
	v6 := !to.Addr().Unmap().Is4()
	s := c.sock(iface, v6)
	if s == nil {
		return errors.New("mdns: interface not joined")
	}
	addr := to.Addr().Unmap()
	if v6 && addr.IsLinkLocalUnicast() && addr.Zone() == "" {
		addr = addr.WithZone(s.name)
	}
	_, err := s.c.WriteToUDPAddrPort(b, netip.AddrPortFrom(addr, to.Port()))
	return err
}

// Close closes the sockets. It does not wait for the reader goroutines, so a
// handler may call it (for example from OnChange); a handler running at that
// moment finishes, and Responder and Browser ignore packets once closed.
func (c *udpConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for idx, ss := range c.socks {
		for _, s := range ss {
			_ = s.c.Close()
		}
		delete(c.socks, idx)
	}
	return nil
}

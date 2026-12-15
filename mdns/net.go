package mdns

import (
	"errors"
	"net/netip"
	"sync"
)

// Port is the mDNS port (RFC 6762 3).
const Port = 5353

// The mDNS multicast groups (RFC 6762 3).
var (
	GroupV4 = netip.MustParseAddr("224.0.0.251")
	GroupV6 = netip.MustParseAddr("ff02::fb")
)

// maxPacket is the largest message we send: the IPv6 minimum MTU less headers,
// so a packet fits any link without fragments (RFC 6762 17 allows more).
const maxPacket = 1280 - 40 - 8

// ErrClosed is returned after Close.
var ErrClosed = errors.New("mdns: closed")

// Interface is a link the responder advertises on, with the addresses it
// announces there.
type Interface struct {
	Index int
	Name  string
	Addrs []netip.Addr
	// Prefixes are the on-link subnets; with link-local addresses they are the
	// sources accepted on this interface (RFC 6762 11).
	Prefixes []netip.Prefix
}

// onLink reports whether a packet from a may be accepted on ifc: a link-local
// source or one inside the interface's prefixes (RFC 6762 11).
func onLink(ifc Interface, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range ifc.Prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Packet is a received datagram.
type Packet struct {
	Data  []byte
	From  netip.AddrPort
	Iface int // index of the receiving interface
}

// Network is the link layer under Responder and Browser.
type Network interface {
	Interfaces() ([]Interface, error)
	// Listen joins the mDNS groups and calls h for every received packet.
	Listen(h func(Packet)) (Conn, error)
}

// Conn sends on the links joined by Listen.
type Conn interface {
	// Multicast sends b to the mDNS groups on interface iface.
	Multicast(iface int, b []byte) error
	// Unicast sends b to one peer through interface iface.
	Unicast(iface int, to netip.AddrPort, b []byte) error
	Close() error
}

// MemNetwork is an in-memory set of links for tests. Sends only queue; Flush
// delivers in send order on the caller's goroutine. Multicast reaches every
// listener on the link, the sender too (as IP_MULTICAST_LOOP does).
type MemNetwork struct {
	mu    sync.Mutex
	hosts []*MemHost
	queue []MemPacket

	// Drop, when set, is asked about every packet; true loses it.
	Drop func(MemPacket) bool
	// Log records every packet sent, dropped or not.
	Log []MemPacket
}

// MemPacket is a packet on a MemNetwork.
type MemPacket struct {
	From      netip.AddrPort
	To        netip.AddrPort // a group for multicast
	Link      string
	Data      []byte
	Multicast bool
}

// MemInterface attaches an interface to a named link.
type MemInterface struct {
	Interface
	Link string
}

// MemHost is one machine on a MemNetwork; it implements Network.
type MemHost struct {
	n      *MemNetwork
	ifaces []MemInterface
	conns  []*memConn
}

// NewMemNetwork returns an empty network.
func NewMemNetwork() *MemNetwork { return &MemNetwork{} }

// NewHost adds a host with the given interfaces.
func (n *MemNetwork) NewHost(ifaces ...MemInterface) *MemHost {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := &MemHost{n: n, ifaces: ifaces}
	n.hosts = append(n.hosts, h)
	return h
}

// SetInterfaces replaces the host's interfaces.
func (h *MemHost) SetInterfaces(ifaces ...MemInterface) {
	h.n.mu.Lock()
	defer h.n.mu.Unlock()
	h.ifaces = ifaces
}

// Interfaces implements Network.
func (h *MemHost) Interfaces() ([]Interface, error) {
	h.n.mu.Lock()
	defer h.n.mu.Unlock()
	out := make([]Interface, len(h.ifaces))
	for i, mi := range h.ifaces {
		out[i] = mi.Interface
	}
	return out, nil
}

// Listen implements Network.
func (h *MemHost) Listen(fn func(Packet)) (Conn, error) {
	h.n.mu.Lock()
	defer h.n.mu.Unlock()
	c := &memConn{h: h, fn: fn}
	h.conns = append(h.conns, c)
	return c, nil
}

func (h *MemHost) iface(index int) (MemInterface, bool) {
	for _, mi := range h.ifaces {
		if mi.Index == index {
			return mi, true
		}
	}
	return MemInterface{}, false
}

type memConn struct {
	h      *MemHost
	fn     func(Packet)
	closed bool
}

func (c *memConn) send(iface int, to netip.AddrPort, b []byte, multicast bool) error {
	n := c.h.n
	n.mu.Lock()
	if c.closed {
		n.mu.Unlock()
		return ErrClosed
	}
	mi, ok := c.h.iface(iface)
	if !ok {
		n.mu.Unlock()
		return errors.New("mdns: no such interface")
	}
	var from netip.Addr
	if len(mi.Addrs) > 0 {
		from = mi.Addrs[0]
	}
	p := MemPacket{From: netip.AddrPortFrom(from, Port), To: to, Link: mi.Link, Data: append([]byte(nil), b...), Multicast: multicast}
	n.Log = append(n.Log, p)
	drop := n.Drop
	n.mu.Unlock()
	if drop != nil && drop(p) {
		return nil
	}
	n.mu.Lock()
	n.queue = append(n.queue, p)
	n.mu.Unlock()
	return nil
}

func (c *memConn) Multicast(iface int, b []byte) error {
	return c.send(iface, netip.AddrPortFrom(GroupV6, Port), b, true)
}

func (c *memConn) Unicast(iface int, to netip.AddrPort, b []byte) error {
	return c.send(iface, to, b, false)
}

func (c *memConn) Close() error {
	c.h.n.mu.Lock()
	defer c.h.n.mu.Unlock()
	c.closed = true
	return nil
}

type delivery struct {
	fn func(Packet)
	p  Packet
}

// Flush delivers queued packets, including those sent meanwhile, and returns
// how many deliveries were made.
func (n *MemNetwork) Flush() int {
	count := 0
	for {
		n.mu.Lock()
		if len(n.queue) == 0 {
			n.mu.Unlock()
			return count
		}
		p := n.queue[0]
		n.queue = n.queue[1:]
		var ds []delivery
		for _, h := range n.hosts {
			for _, mi := range h.ifaces {
				if mi.Link != p.Link || (!p.Multicast && !hasAddr(mi.Addrs, p.To.Addr())) {
					continue
				}
				for _, c := range h.conns {
					if !c.closed {
						ds = append(ds, delivery{c.fn, Packet{Data: p.Data, From: p.From, Iface: mi.Index}})
					}
				}
			}
		}
		n.mu.Unlock()
		for _, d := range ds {
			d.fn(d.p)
			count++
		}
	}
}

// Pending returns the number of queued packets.
func (n *MemNetwork) Pending() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queue)
}

// TakeLog returns the packets sent since the last call.
func (n *MemNetwork) TakeLog() []MemPacket {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.Log
	n.Log = nil
	return l
}

func hasAddr(addrs []netip.Addr, a netip.Addr) bool {
	for _, x := range addrs {
		if x == a {
			return true
		}
	}
	return false
}

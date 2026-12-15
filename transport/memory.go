package transport

import (
	"net/netip"
	"sync"
)

// Network is an in-memory datagram network for tests. Send only queues;
// Flush delivers in send order on the caller's goroutine, so a test decides
// when packets arrive and nothing runs concurrently.
type Network struct {
	mu       sync.Mutex
	conns    map[netip.AddrPort]*memConn
	queue    []Packet
	nextPort uint16

	// Drop, when set, is asked about every sent packet; true loses it.
	Drop func(Packet) bool
	// Sent counts every Send that was accepted, Dropped those Drop lost.
	Sent, Dropped int
}

// NewNetwork returns an empty network.
func NewNetwork() *Network {
	return &Network{conns: map[netip.AddrPort]*memConn{}, nextPort: 49152}
}

type memConn struct {
	n      *Network
	addr   netip.AddrPort
	h      Handler
	closed bool
}

// Listen binds addr on the network; port 0 picks a free one.
func (n *Network) Listen(addr netip.AddrPort, h Handler) (Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if addr.Port() == 0 {
		for n.conns[netip.AddrPortFrom(addr.Addr(), n.nextPort)] != nil {
			n.nextPort++
		}
		addr = netip.AddrPortFrom(addr.Addr(), n.nextPort)
		n.nextPort++
	}
	if n.conns[addr] != nil {
		return nil, ErrAddressInUse
	}
	c := &memConn{n: n, addr: addr, h: h}
	n.conns[addr] = c
	return c, nil
}

func (c *memConn) LocalAddr() netip.AddrPort { return c.addr }

func (c *memConn) Send(to netip.AddrPort, b []byte) error {
	n := c.n
	n.mu.Lock()
	if c.closed {
		n.mu.Unlock()
		return ErrClosed
	}
	if len(b) > MaxUDPPayload(to.Addr()) {
		n.mu.Unlock()
		return ErrTooLarge
	}
	p := Packet{From: c.addr, To: to, Data: append([]byte(nil), b...)}
	n.Sent++
	drop := n.Drop
	n.mu.Unlock()
	if drop != nil && drop(p) {
		n.mu.Lock()
		n.Dropped++
		n.mu.Unlock()
		return nil
	}
	n.mu.Lock()
	n.queue = append(n.queue, p)
	n.mu.Unlock()
	return nil
}

func (c *memConn) Close() error {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	if !c.closed {
		c.closed = true
		delete(c.n.conns, c.addr)
	}
	return nil
}

// Pending returns the number of queued packets.
func (n *Network) Pending() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queue)
}

// Flush delivers queued packets, including those sent by handlers meanwhile,
// until the queue is empty, and returns how many reached a listener.
// Packets to an address nobody listens on are lost.
func (n *Network) Flush() int {
	delivered := 0
	for {
		n.mu.Lock()
		if len(n.queue) == 0 {
			n.mu.Unlock()
			return delivered
		}
		p := n.queue[0]
		n.queue = n.queue[1:]
		c := n.conns[p.To]
		n.mu.Unlock()
		if c != nil {
			delivered++
			c.h(p)
		}
	}
}

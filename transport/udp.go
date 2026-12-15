package transport

import (
	"errors"
	"net"
	"net/netip"
	"sync"
)

// UDPConn is a UDP socket. Bound to the IPv6 unspecified address it is dual
// stack where the OS allows it, and IPv4 peers appear as plain IPv4 addresses.
type UDPConn struct {
	c    *net.UDPConn
	h    Handler
	done chan struct{}
	once sync.Once
}

// ListenUDP binds addr (port 0 picks one) and calls h for each datagram on its
// own goroutine; a node posts the packet to its loop. Close must not be called from h.
func ListenUDP(addr netip.AddrPort, h Handler) (*UDPConn, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	u := &UDPConn{c: c, h: h, done: make(chan struct{})}
	go u.read()
	return u, nil
}

func (u *UDPConn) read() {
	defer close(u.done)
	local := u.LocalAddr()
	// One byte over the larger (IPv4) limit, so oversized messages show.
	buf := make([]byte, MessageSizeLimit-20-8+1)
	for {
		n, from, err := u.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if n > MaxUDPPayload(from.Addr()) {
			continue
		}
		u.h(Packet{From: from, To: local, Data: append([]byte(nil), buf[:n]...)})
	}
}

// LocalAddr returns the bound address.
func (u *UDPConn) LocalAddr() netip.AddrPort { return u.c.LocalAddr().(*net.UDPAddr).AddrPort() }

// Send transmits b to the peer.
func (u *UDPConn) Send(to netip.AddrPort, b []byte) error {
	if len(b) > MaxUDPPayload(to.Addr()) {
		return ErrTooLarge
	}
	_, err := u.c.WriteToUDPAddrPort(b, to)
	if errors.Is(err, net.ErrClosed) {
		return ErrClosed
	}
	return err
}

// Close closes the socket and waits for the reader goroutine to stop.
func (u *UDPConn) Close() error {
	var err error
	u.once.Do(func() { err = u.c.Close() })
	<-u.done
	return err
}

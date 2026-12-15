// Package transport carries Matter messages as datagrams: UDP over IPv6 and
// IPv4 (spec 4.4.4) and an in-memory network for tests. TCP and BLE come later.
package transport

import (
	"errors"
	"net/netip"
)

// MessageSizeLimit is the IPv6 minimum MTU every message must fit in, IP and
// UDP headers included (spec 4.4.4).
const MessageSizeLimit = 1280

var (
	// ErrClosed is returned by Send on a closed connection.
	ErrClosed = errors.New("transport: closed")
	// ErrTooLarge is returned by Send for a message over the 4.4.4 limit.
	ErrTooLarge = errors.New("transport: message too large")
	// ErrAddressInUse is returned by Network.Listen for an address already bound.
	ErrAddressInUse = errors.New("transport: address in use")
)

// MaxUDPPayload is the largest Matter message over UDP to or from a: the
// 1280-byte limit minus the IP (40 or 20 bytes) and UDP (8 bytes) headers.
func MaxUDPPayload(a netip.Addr) int {
	if a.Unmap().Is4() {
		return MessageSizeLimit - 20 - 8
	}
	return MessageSizeLimit - 40 - 8
}

// Packet is a received datagram.
type Packet struct {
	From netip.AddrPort
	To   netip.AddrPort // the local address it arrived on
	Data []byte
}

// Handler receives datagrams. Messages over the 4.4.4 limit are dropped
// before it (4.4.4: SHALL NOT be processed).
type Handler func(Packet)

// Conn is a bound datagram endpoint.
type Conn interface {
	LocalAddr() netip.AddrPort
	// Send transmits one message; b may be reused when Send returns.
	Send(to netip.AddrPort, b []byte) error
	Close() error
}

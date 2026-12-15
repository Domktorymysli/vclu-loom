package session

import (
	"encoding/binary"
	"io"
	"net/netip"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
)

// Operational Node ID range (spec 2.5.5, Table 4), where ephemeral initiator IDs come from.
const (
	minOperationalNodeID = 0x0000_0000_0000_0001
	maxOperationalNodeID = 0xFFFF_FFEF_FFFF_FFFF
)

// Unsecured is an Unsecured Session Context (4.13.2.1), used for session
// establishment. It implements exchange.Session.
type Unsecured struct {
	m         *Manager
	initiator bool
	node      uint64 // Ephemeral Initiator Node ID
	peer      netip.AddrPort
	recv      message.Reception
	synced    bool
	params    exchange.SessionParams
	lastRx    time.Time
	closed    bool
	pins      int // Retain count
}

// NewUnsecured creates an initiator context to peer with a fresh random
// Ephemeral Initiator Node ID (4.13.2.1).
func (m *Manager) NewUnsecured(peer netip.AddrPort) (*Unsecured, error) {
	for {
		var b [8]byte
		if _, err := io.ReadFull(m.cfg.Rand, b[:]); err != nil {
			return nil, err
		}
		id := binary.LittleEndian.Uint64(b[:])
		if id < minOperationalNodeID || id > maxOperationalNodeID || m.findUnsecured(true, id) != nil {
			continue
		}
		return m.addUnsecured(true, id, peer)
	}
}

func (m *Manager) findUnsecured(initiator bool, node uint64) *Unsecured {
	for _, u := range m.unsecured {
		if u.initiator == initiator && u.node == node {
			return u
		}
	}
	return nil
}

func (m *Manager) addUnsecured(initiator bool, node uint64, peer netip.AddrPort) (*Unsecured, error) {
	if len(m.unsecured) >= m.cfg.MaxUnsecured {
		// Evict the idle context that heard from its peer longest ago; one with
		// an open exchange or a pin stays (CHIP evicts only unreferenced ones).
		var old *Unsecured
		for _, u := range m.unsecured {
			if u.pins == 0 && !m.cfg.Exchanges.Open(u) && (old == nil || u.lastRx.Before(old.lastRx)) {
				old = u
			}
		}
		if old == nil {
			return nil, ErrTooManySessions
		}
		old.Close()
	}
	u := &Unsecured{m: m, initiator: initiator, node: node, peer: peer,
		params: exchange.DefaultSessionParams(), lastRx: m.now()}
	m.unsecured = append(m.unsecured, u)
	return u, nil
}

// Retain pins the context against eviction, e.g. for a session establishment
// in progress; each Retain needs a Release.
func (u *Unsecured) Retain() { u.pins++ }

// Release undoes one Retain.
func (u *Unsecured) Release() {
	if u.pins > 0 {
		u.pins--
	}
}

// Close removes the context; later sends fail and its messages are unknown.
func (u *Unsecured) Close() {
	if u.closed {
		return
	}
	u.closed = true
	for i, v := range u.m.unsecured {
		if v == u {
			u.m.unsecured = append(u.m.unsecured[:i], u.m.unsecured[i+1:]...)
			break
		}
	}
}

// Initiator reports the Session Role.
func (u *Unsecured) Initiator() bool { return u.initiator }

// EphemeralNodeID returns the Ephemeral Initiator Node ID.
func (u *Unsecured) EphemeralNodeID() uint64 { return u.node }

// Peer returns the peer's address, as last seen.
func (u *Unsecured) Peer() netip.AddrPort { return u.peer }

// SetPeerParams records the session parameters the peer advertised during establishment.
func (u *Unsecured) SetPeerParams(p exchange.SessionParams) { u.params = p }

// Seal frames a message with the Global Unencrypted Message Counter (4.6.6,
// 4.14.1.2): the initiator sends its ephemeral ID as Source, the responder as Destination.
func (u *Unsecured) Seal(ph *message.ProtocolHeader, payload []byte) ([]byte, uint32, error) {
	if u.closed {
		return nil, 0, ErrClosed
	}
	c, err := u.m.global.Next()
	if err != nil {
		return nil, 0, err
	}
	h := message.Header{MessageCounter: c}
	if u.initiator {
		h.Source, h.HasSource = u.node, true
	} else {
		h.DestNode, h.HasDestNode = u.node, true
	}
	b, err := h.Append(make([]byte, 0, h.Size()+ph.Size()+len(payload)))
	if err != nil {
		return nil, 0, err
	}
	if b, err = ph.Append(b); err != nil {
		return nil, 0, err
	}
	return append(b, payload...), c, nil
}

// Transmit sends an encoded message to the peer.
func (u *Unsecured) Transmit(msg []byte) error {
	if u.closed {
		return ErrClosed
	}
	return u.m.transmit(u.peer, msg)
}

// PeerParams returns the peer's session parameters (defaults until SetPeerParams).
func (u *Unsecured) PeerParams() exchange.SessionParams { return u.params }

// PeerActive is PeerActiveMode (4.13.3.1).
func (u *Unsecured) PeerActive(now time.Time) bool {
	return now.Sub(u.lastRx) < u.params.ActiveThreshold
}

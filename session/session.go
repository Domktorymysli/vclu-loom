// Package session implements Matter unicast sessions (spec 4.13): unsecured
// session contexts for session establishment, the secure session table, and
// the receive path from the transport to the exchange layer (4.7.2) and the
// send path from an exchange to the transport (4.7.1). matter.js counterpart:
// protocol/src/session. CONFORMANCE.md lists the official tests it passes.
//
// A Manager is not safe for concurrent use: one node loop owns it, as it owns
// the exchange.Manager it feeds. Nothing in it panics on network input.
package session

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// Reasons a received message is dropped, passed to Config.OnDrop.
var (
	ErrMalformed          = errors.New("session: malformed message")
	ErrGroupUnsupported   = errors.New("session: group messages not supported yet")
	ErrPrivacy            = errors.New("session: privacy flag on a unicast message")
	ErrNodeIDs            = errors.New("session: unsecured message needs exactly one of source and destination node")
	ErrUnknownSession     = errors.New("session: unknown session")
	ErrNotActive          = errors.New("session: session not active")
	ErrAuth               = errors.New("session: message failed authentication")
	ErrEncryptionRequired = errors.New("session: message must be encrypted")
	ErrEstablishment      = errors.New("session: session establishment message on a secure session")
	ErrTooManySessions    = errors.New("session: no free session") // also a full unsecured table
)

// Errors returned to callers.
var (
	// ErrClosed is returned when sending on a closed session.
	ErrClosed = errors.New("session: closed")
	// ErrNotBound is returned when sending before Bind.
	ErrNotBound = errors.New("session: no transport bound")
)

// Defaults for Config.
const (
	DefaultMaxUnsecured = 16
	DefaultMaxSecure    = 32
)

// Config configures a Manager.
type Config struct {
	Clock     clock.Clock
	Exchanges *exchange.Manager
	// Rand supplies counters, ephemeral node IDs and session IDs; nil is crypto/rand.
	Rand io.Reader
	// MaxUnsecured caps unsecured contexts; past it the least recently active
	// one without an open exchange or pin goes, or the new message is dropped.
	MaxUnsecured int
	// MaxSecure caps secure sessions; past it the least recently used active one goes (4.11.1.1).
	MaxSecure int
	// OnDrop, when set, is told why a received message was dropped.
	OnDrop func(from netip.AddrPort, reason error)
}

// Manager owns a node's sessions.
type Manager struct {
	cfg       Config
	conn      transport.Conn
	global    *message.Counter // Global Unencrypted Message Counter (Table 16)
	unsecured []*Unsecured
	secure    map[uint16]*Secure
	nextID    uint16
	onClose   []func(*Secure)
}

// OnClose registers f to be told about each secure session that closes (e.g. to end its subscriptions).
func (m *Manager) OnClose(f func(*Secure)) { m.onClose = append(m.onClose, f) }

// NewManager returns a Manager; cfg.Clock and cfg.Exchanges are required.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Clock == nil || cfg.Exchanges == nil {
		return nil, errors.New("session: Clock and Exchanges are required")
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.MaxUnsecured <= 0 {
		cfg.MaxUnsecured = DefaultMaxUnsecured
	}
	if cfg.MaxSecure <= 0 {
		cfg.MaxSecure = DefaultMaxSecure
	}
	cfg.MaxSecure = min(cfg.MaxSecure, 0xFFFF) // leaves a free non-zero ID for Allocate

	g, err := message.NewGlobalCounter(cfg.Rand)
	if err != nil {
		return nil, err
	}
	var b [2]byte
	if _, err := io.ReadFull(cfg.Rand, b[:]); err != nil {
		return nil, err
	}
	// 4.13.2.4: IDs start at a random point and then count up, skipping 0.
	return &Manager{cfg: cfg, global: g, secure: map[uint16]*Secure{}, nextID: uint16(b[0])<<8 | uint16(b[1])}, nil
}

// Bind sets the transport the sessions send on; Receive is its handler.
func (m *Manager) Bind(c transport.Conn) { m.conn = c }

func (m *Manager) now() time.Time { return m.cfg.Clock.Now() }

func (m *Manager) transmit(to netip.AddrPort, msg []byte) error {
	if m.conn == nil {
		return ErrNotBound
	}
	return m.conn.Send(to, msg)
}

// Receive processes one datagram (4.7.2) and hands accepted messages to the
// exchange layer. It is a transport.Handler.
func (m *Manager) Receive(p transport.Packet) {
	if err := m.receive(p); err != nil && m.cfg.OnDrop != nil {
		m.cfg.OnDrop(p.From, err)
	}
}

func (m *Manager) receive(p transport.Packet) error {
	h, hl, err := message.DecodeHeader(p.Data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	switch {
	case h.SessionType != message.UnicastSession:
		return ErrGroupUnsupported
	case h.Privacy:
		// 4.9 allows it; CHIP drops privacy on unicast and nobody sends it.
		return ErrPrivacy
	case h.Unsecured():
		return m.receiveUnsecured(p, &h, hl)
	default:
		return m.receiveSecure(p, &h, hl)
	}
}

// unencryptedAllowed is 4.13.2: only session establishment, UDC and Secure
// Channel status reports travel unencrypted, plus the MRP standalone ack.
func unencryptedAllowed(p *message.ProtocolHeader) bool {
	switch p.Protocol {
	case message.ProtocolUDC:
		return true
	case message.ProtocolSecureChannel:
		return p.Opcode == message.OpStandaloneAck || isEstablishment(p.Opcode) || p.Opcode == opStatusReport
	}
	return false
}

// Secure Channel opcodes (Table 18) the session layer filters on.
const opStatusReport = 0x40

// isEstablishment reports the PASE and CASE opcodes (Table 18).
func isEstablishment(op uint8) bool {
	return op >= 0x20 && op <= 0x24 || op >= 0x30 && op <= 0x33
}

func (m *Manager) receiveUnsecured(p transport.Packet, h *message.Header, hl int) error {
	// 4.13.2.1 and 4.14.1.2: the initiator sends a Source, the responder a Destination.
	if h.HasSource == h.HasDestNode || h.HasDestGroup {
		return ErrNodeIDs
	}
	ph, n, err := message.DecodeProtocolHeader(p.Data[hl:])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !unencryptedAllowed(&ph) {
		return ErrEncryptionRequired
	}
	var u *Unsecured
	if h.HasSource {
		if u = m.findUnsecured(false, h.Source); u == nil {
			if u, err = m.addUnsecured(false, h.Source, p.From); err != nil {
				return err
			}
		}
	} else if u = m.findUnsecured(true, h.DestNode); u == nil {
		return ErrUnknownSession
	}
	u.lastRx = m.now()
	dup := false
	if !u.synced {
		// 4.6.7 step 1.c.ii: the state is created from this message (4.6.5.4).
		u.recv, u.synced = message.NewReception(h.MessageCounter), true
	} else if u.recv.CheckUnencrypted(h.MessageCounter) != nil {
		dup = true
	} else {
		u.recv.CommitUnencrypted(h.MessageCounter)
	}
	if !dup {
		// As for secure sessions, a duplicate does not move the peer.
		u.peer = p.From
	}
	m.cfg.Exchanges.Receive(exchange.Incoming{
		Session: u, MessageCounter: h.MessageCounter, Duplicate: dup, Control: h.Control,
		Header: ph, Payload: p.Data[hl+n:],
	})
	return nil
}

func (m *Manager) receiveSecure(p transport.Packet, h *message.Header, hl int) error {
	s := m.secure[h.SessionID]
	if s == nil {
		return ErrUnknownSession
	}
	if s.state != stateActive {
		return ErrNotActive
	}
	plain, err := message.Open(nil, s.dec, p.Data, h, hl, s.nonceNodeOpen())
	if err != nil {
		return ErrAuth
	}
	ph, n, err := message.DecodeProtocolHeader(plain)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if ph.Protocol == message.ProtocolSecureChannel && isEstablishment(ph.Opcode) {
		// 4.14.1.2, 4.14.2.3: establishment messages use the unsecured session.
		return ErrEstablishment
	}
	// 4.6.7: counter check after the MIC; only a new counter is committed.
	dup := errors.Is(s.recv.CheckUnicast(h.MessageCounter), message.ErrDuplicate)
	now := m.now()
	s.lastRx, s.lastUse = now, now
	if !dup {
		s.recv.CommitUnicast(h.MessageCounter)
		// A replay is authentic too, so only a new message may move the peer.
		s.peer = p.From
	}
	m.cfg.Exchanges.Receive(exchange.Incoming{
		Session: s, MessageCounter: h.MessageCounter, Duplicate: dup, Control: h.Control,
		Header: ph, Payload: plain[n:],
	})
	return nil
}

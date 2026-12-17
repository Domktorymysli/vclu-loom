package session

import (
	"crypto/cipher"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
)

// Kind is the Session Type of a secure session (4.13.3.1).
type Kind uint8

const (
	PASE Kind = iota + 1
	CASE
)

type state uint8

const (
	stateEstablishing state = iota
	stateActive
	stateClosed
)

// Secure is a Secure Session Context (4.13.3.1). It implements exchange.Session.
type Secure struct {
	m           *Manager
	kind        Kind
	state       state
	initiator   bool
	localID     uint16
	peerID      uint16
	localNode   uint64
	peerNode    uint64
	fabricIndex uint8
	peerCATs    []uint32
	peer        netip.AddrPort
	enc, dec    cipher.AEAD
	challenge   []byte
	counter     interface{ Next() (uint32, error) } // *message.Counter
	recv        message.Reception
	params      exchange.SessionParams
	created     time.Time
	lastRx      time.Time // ActiveTimestamp
	lastUse     time.Time // SessionTimestamp
}

// Allocate reserves a Local Session Identifier for a session being
// established (4.13.2.4): unique among this node's PASE and CASE sessions, never 0.
// When the table is full, the least recently used active session is closed (4.11.1.1).
func (m *Manager) Allocate(kind Kind) (*Secure, error) {
	if len(m.secure) >= m.cfg.MaxSecure && !m.evict() {
		return nil, ErrTooManySessions
	}
	// At most MaxSecure IDs are taken, so this ends within MaxSecure+2 steps.
	for {
		m.nextID++
		if m.nextID == 0 || m.secure[m.nextID] != nil {
			continue
		}
		now := m.now()
		s := &Secure{m: m, kind: kind, localID: m.nextID, created: now, lastRx: now, lastUse: now,
			params: exchange.DefaultSessionParams()}
		m.secure[s.localID] = s
		return s, nil
	}
}

// evict closes the least recently used active session; sessions still being
// established are kept. CloseSession (4.11.1.4) is not sent yet.
func (m *Manager) evict() bool {
	var old *Secure
	for _, s := range m.secure {
		if s.state == stateActive && (old == nil || s.lastUse.Before(old.lastUse) ||
			s.lastUse.Equal(old.lastUse) && s.localID < old.localID) {
			old = s
		}
	}
	if old == nil {
		return false
	}
	old.Close()
	return true
}

// CloseFabric closes every secure session of a fabric (11.18.6.12, RemoveFabric) and returns
// how many it closed.
func (m *Manager) CloseFabric(index uint8) int {
	n := 0
	for _, s := range m.secure {
		if s.fabricIndex == index && s.state != stateClosed {
			s.Close()
			n++
		}
	}
	return n
}

// ClosePASE closes every PASE session (fail-safe cleanup and CommissioningComplete,
// 11.10.7.2.2 step 2, 11.10.7.6 step 4) and returns how many it closed.
func (m *Manager) ClosePASE() int {
	n := 0
	for _, s := range m.secure {
		if s.kind == PASE && s.state != stateClosed {
			s.Close()
			n++
		}
	}
	return n
}

// ErrBound is returned by BindFabric for a CASE session or a PASE session that has a fabric.
var ErrBound = errors.New("session: session already has a fabric")

// BindFabric gives a PASE session the fabric just added by AddNOC over it (11.18.6.8 step 10.a).
func (s *Secure) BindFabric(index uint8) error {
	if s.kind != PASE || s.fabricIndex != 0 || index == 0 {
		return ErrBound
	}
	s.fabricIndex = index
	return nil
}

// Find returns the session with Local Session Identifier id, or nil.
func (m *Manager) Find(id uint16) *Secure { return m.secure[id] }

// Active returns the active secure sessions of kind (0: PASE and CASE), by Local Session Identifier.
func (m *Manager) Active(kind Kind) []*Secure {
	var out []*Secure
	for _, s := range m.secure {
		if s.state == stateActive && (kind == 0 || s.kind == kind) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *Secure) int { return int(a.localID) - int(b.localID) })
	return out
}

// Count returns how many secure sessions of kind (0: PASE and CASE) are active.
func (m *Manager) Count(kind Kind) int {
	n := 0
	for _, s := range m.secure {
		if s.state == stateActive && (kind == 0 || s.kind == kind) {
			n++
		}
	}
	return n
}

// Activation is what a finished session establishment hands to its session.
type Activation struct {
	Initiator     bool
	PeerSessionID uint16
	Peer          netip.AddrPort
	Keys          Keys // wiped by Activate
	PeerParams    exchange.SessionParams
	LocalNode     uint64 // CASE only; 0 for PASE (4.13.3.1)
	PeerNode      uint64
	FabricIndex   uint8
	PeerCATs      []uint32 // CASE only (4.14.2.7)
}

// Activate installs the keys and starts the Application Data Phase (4.13.3):
// the local counter is initialised per 4.6.1.1 and the peer's synchronised
// max_message_counter set to 0 (4.14.1.2, 4.14.2.3).
func (s *Secure) Activate(a Activation) error {
	defer a.Keys.Wipe()
	if s.state != stateEstablishing {
		return errors.New("session: Activate on a session not being established")
	}
	if a.PeerSessionID == 0 {
		return errors.New("session: peer session ID 0")
	}
	enc, dec := a.Keys.R2I, a.Keys.I2R
	if a.Initiator {
		enc, dec = a.Keys.I2R, a.Keys.R2I
	}
	var err error
	if s.enc, err = mcrypto.NewAEAD(enc); err != nil {
		return err
	}
	if s.dec, err = mcrypto.NewAEAD(dec); err != nil {
		return err
	}
	if s.counter, err = message.NewSessionCounter(s.m.cfg.Rand); err != nil {
		return err
	}
	s.challenge = append([]byte(nil), a.Keys.AttestationChallenge...)
	s.initiator, s.peerID, s.peer = a.Initiator, a.PeerSessionID, a.Peer
	s.localNode, s.peerNode, s.fabricIndex = a.LocalNode, a.PeerNode, a.FabricIndex
	s.peerCATs = append([]uint32(nil), a.PeerCATs...)
	if s.kind == PASE {
		s.localNode, s.peerNode, s.peerCATs = 0, 0, nil
	}
	s.params = a.PeerParams
	s.recv = message.NewReception(0)
	now := s.m.now()
	s.lastRx, s.lastUse = now, now
	s.state = stateActive
	return nil
}

// Close removes the session from the table and drops its keys.
func (s *Secure) Close() {
	if s.state == stateClosed {
		return
	}
	s.state = stateClosed
	s.enc, s.dec = nil, nil
	wipe(s.challenge)
	if s.m.secure[s.localID] == s {
		delete(s.m.secure, s.localID)
	}
	for _, f := range s.m.onClose {
		f(s)
	}
}

// Kind returns PASE or CASE.
func (s *Secure) Kind() Kind { return s.kind }

// Active reports whether the session is in the Application Data Phase.
func (s *Secure) Active() bool { return s.state == stateActive }

// Initiator reports the Session Role.
func (s *Secure) Initiator() bool { return s.initiator }

// LocalSessionID returns the Local Session Identifier.
func (s *Secure) LocalSessionID() uint16 { return s.localID }

// PeerSessionID returns the Peer Session Identifier.
func (s *Secure) PeerSessionID() uint16 { return s.peerID }

// PeerNode returns the Peer Node ID (0 for PASE).
func (s *Secure) PeerNode() uint64 { return s.peerNode }

// LocalNode returns the Local Node ID (0 for PASE).
func (s *Secure) LocalNode() uint64 { return s.localNode }

// PeerCATs returns the peer's CASE Authenticated Tags (none for PASE).
func (s *Secure) PeerCATs() []uint32 { return append([]uint32(nil), s.peerCATs...) }

// FabricIndex returns the Local Fabric Index (0 until AddNOC on a PASE session).
func (s *Secure) FabricIndex() uint8 { return s.fabricIndex }

// Peer returns the peer's address, as last seen on a new authenticated message.
func (s *Secure) Peer() netip.AddrPort { return s.peer }

// AttestationChallenge returns a copy of the challenge for device attestation (6.2.3).
func (s *Secure) AttestationChallenge() []byte { return append([]byte(nil), s.challenge...) }

// SessionTimestamp returns when a message was last sent or received.
func (s *Secure) SessionTimestamp() time.Time { return s.lastUse }

// nonceNodeOpen is the nonce source node for a received message (4.8.1.1):
// the peer for CASE, the Unspecified Node ID for PASE.
func (s *Secure) nonceNodeOpen() uint64 { return s.peerNode }

// Seal frames and encrypts a message with the session's next counter (4.7.1, 4.8.2).
func (s *Secure) Seal(ph *message.ProtocolHeader, payload []byte) ([]byte, uint32, error) {
	if s.state != stateActive {
		return nil, 0, ErrClosed
	}
	c, err := s.counter.Next()
	if err != nil {
		return nil, 0, err
	}
	h := message.Header{SessionID: s.peerID, MessageCounter: c}
	plain, err := ph.Append(make([]byte, 0, ph.Size()+len(payload)))
	if err != nil {
		return nil, 0, err
	}
	plain = append(plain, payload...)
	msg, err := message.Seal(make([]byte, 0, h.Size()+len(plain)+mcrypto.AEADMICSize), s.enc, &h, s.localNode, plain)
	if err != nil {
		return nil, 0, err
	}
	s.lastUse = s.m.now()
	return msg, c, nil
}

// Transmit sends an encoded message to the peer.
func (s *Secure) Transmit(msg []byte) error {
	if s.state != stateActive {
		return ErrClosed
	}
	return s.m.transmit(s.peer, msg)
}

// PeerParams returns the peer's session parameters.
func (s *Secure) PeerParams() exchange.SessionParams { return s.params }

// PeerActive is PeerActiveMode (4.13.3.1).
func (s *Secure) PeerActive(now time.Time) bool {
	return now.Sub(s.lastRx) < s.params.ActiveThreshold
}

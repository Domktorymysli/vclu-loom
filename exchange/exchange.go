// Package exchange implements Matter message exchanges (spec 4.10) and the
// Message Reliability Protocol (4.12) as a state machine on an injected clock.
// It sits on a Session, which seals and transmits; the session layer calls
// Manager.Receive with each decrypted, duplicate-checked message. matter.js
// counterpart: protocol/src/protocol (ExchangeManager, MessageExchange).
//
// A Manager is not safe for concurrent use: one node loop owns it, and timer
// callbacks reach that loop through Config.Post.
package exchange

import (
	"container/heap"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/message"
)

var (
	// ErrClosed is returned by Send on a closed exchange.
	ErrClosed = errors.New("exchange: closed")
	// ErrBusy is returned by Send while a reliable message is unacknowledged (4.10).
	ErrBusy = errors.New("exchange: reliable message pending")
	// ErrTooManyExchanges is returned by NewExchange when Config.MaxExchanges are open.
	ErrTooManyExchanges = errors.New("exchange: too many exchanges")
	// ErrDeliveryFailed is passed to Delegate.OnDeliveryFailed after the last retransmission.
	ErrDeliveryFailed = errors.New("exchange: message not acknowledged")
)

// Session is what the exchange layer needs from an unsecured or secure
// unicast session. Implementations must be comparable (pointer types): the
// session is part of the exchange key (4.10.2).
type Session interface {
	// Seal encodes a protocol message with the session's next message counter.
	Seal(h *message.ProtocolHeader, payload []byte) (msg []byte, counter uint32, err error)
	// Transmit sends an encoded message; retransmissions resend the same bytes (4.12.5.1).
	Transmit(msg []byte) error
	// PeerParams returns the peer's session parameters.
	PeerParams() SessionParams
	// PeerActive reports PeerActiveMode (4.13.3.1): a message from the peer within its active threshold.
	PeerActive(now time.Time) bool
}

// Delegate receives the messages of one exchange.
type Delegate interface {
	// OnMessage gets each new message of the exchange; duplicates and standalone acks are not passed up.
	OnMessage(e *Exchange, h *message.ProtocolHeader, payload []byte)
	// OnDeliveryFailed reports a reliable message never acknowledged (4.12.2.1, 4.12.6.1).
	OnDeliveryFailed(e *Exchange, err error)
}

// Incoming is a message the session layer has decrypted and checked for duplicates.
type Incoming struct {
	Session        Session
	MessageCounter uint32
	Duplicate      bool // marked by the reception state (4.6.7)
	Group          bool // Group Session Type
	Control        bool // C flag
	Header         message.ProtocolHeader
	Payload        []byte
}

// SendFlags modify Exchange.Send.
type SendFlags uint8

// NoAckRequest sends without the R flag, outside MRP.
const NoAckRequest SendFlags = 1

// Config configures a Manager.
type Config struct {
	Clock clock.Clock
	// Rand supplies the first Exchange ID and the backoff jitter; nil is crypto/rand.
	Rand io.Reader
	// Post runs a timer callback on the node's loop. Nil calls it directly,
	// which is only safe with clock.Fake or a caller that serialises.
	Post func(func())
	// MaxTransmissions is MRP_MAX_TRANSMISSIONS; 0 means 5.
	MaxTransmissions int
	// MaxExchanges caps open exchanges, closing ones included; 0 means
	// DefaultMaxExchanges. Unsolicited messages past it are acknowledged and dropped.
	MaxExchanges int
	// MaxPerSession caps the exchanges a peer opens on one session; 0 means
	// DefaultMaxPerSession. Past it its unsolicited messages are acknowledged and dropped.
	MaxPerSession int
	// BackoffExtra is added to every retransmission timeout, e.g. an ICD sender's fast polling interval (4.12.2.1).
	BackoffExtra time.Duration
}

type key struct {
	s         Session
	id        uint16
	initiator bool
}

// DefaultMaxExchanges is the default Config.MaxExchanges; connectedhomeip
// defaults CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS to 16 for embedded nodes.
const DefaultMaxExchanges = 64

// DefaultMaxPerSession is the default Config.MaxPerSession: one session cannot take
// the whole pool from the others (CHIP has no such limit; its pool is 16). Twice im's
// pending invokes per session, so a session full of them still gets BUSY and reads.
const DefaultMaxPerSession = 16

// Manager owns the exchanges of a node.
type Manager struct {
	cfg       Config
	exchanges map[key]*Exchange
	responder map[Session]int // open responder exchanges per session
	due       deadlines       // exchanges with an MRP deadline, earliest first
	seq       uint64
	accept    map[message.ProtocolID]func(*Exchange) Delegate
	nextID    uint16
	haveID    bool
	timer     clock.Timer
	timerAt   time.Time
	timerGen  uint64 // a stale callback, already posted when its timer was replaced, is ignored
}

// NewManager returns a Manager; cfg.Clock is required.
func NewManager(cfg Config) *Manager {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Post == nil {
		cfg.Post = func(f func()) { f() }
	}
	if cfg.MaxTransmissions <= 0 {
		cfg.MaxTransmissions = DefaultMaxTransmissions
	}
	if cfg.MaxExchanges <= 0 {
		cfg.MaxExchanges = DefaultMaxExchanges
	}
	if cfg.MaxPerSession <= 0 {
		cfg.MaxPerSession = DefaultMaxPerSession
	}
	return &Manager{cfg: cfg, exchanges: map[key]*Exchange{}, responder: map[Session]int{}, accept: map[message.ProtocolID]func(*Exchange) Delegate{}}
}

// Register accepts unsolicited messages of protocol p (4.10.3.1); accept
// returns the delegate of each new responder exchange, or nil to decline it.
func (m *Manager) Register(p message.ProtocolID, accept func(*Exchange) Delegate) {
	m.accept[p] = accept
}

// Open reports whether any exchange on s is still open or awaiting an
// acknowledgement; the session layer keeps such a session.
func (m *Manager) Open(s Session) bool {
	for k := range m.exchanges {
		if k.s == s {
			return true
		}
	}
	return false
}

// Count returns the number of exchanges held, closing ones awaiting an ack included.
func (m *Manager) Count() int { return len(m.exchanges) }

// Unregister stops accepting new exchanges for p.
func (m *Manager) Unregister(p message.ProtocolID) { delete(m.accept, p) }

// NewExchange opens an initiator exchange on s with a fresh Exchange ID (4.10.2).
func (m *Manager) NewExchange(s Session, d Delegate) (*Exchange, error) {
	if len(m.exchanges) >= m.cfg.MaxExchanges {
		return nil, ErrTooManyExchanges
	}
	if !m.haveID {
		var b [2]byte
		_, _ = io.ReadFull(m.cfg.Rand, b[:])
		m.nextID, m.haveID = binary.LittleEndian.Uint16(b[:]), true
	}
	for m.exchanges[key{s, m.nextID, true}] != nil {
		m.nextID++
	}
	e := m.add(s, m.nextID, true, d)
	m.nextID++
	return e, nil
}

func (m *Manager) add(s Session, id uint16, initiator bool, d Delegate) *Exchange {
	m.seq++
	e := &Exchange{m: m, s: s, id: id, initiator: initiator, d: d, seq: m.seq, hidx: -1}
	m.exchanges[key{s, id, initiator}] = e
	if !initiator {
		m.responder[s]++
	}
	return e
}

func (m *Manager) remove(e *Exchange) {
	if e.removed {
		return
	}
	e.removed = true
	delete(m.exchanges, key{e.s, e.id, e.initiator})
	if !e.initiator {
		if m.responder[e.s]--; m.responder[e.s] <= 0 {
			delete(m.responder, e.s)
		}
	}
	if e.hidx >= 0 {
		heap.Remove(&m.due, e.hidx)
	}
}

// update files e's MRP deadline in the heap after its state changed.
func (m *Manager) update(e *Exchange) {
	t, ok := e.deadline()
	switch {
	case e.removed || !ok:
		if e.hidx >= 0 {
			heap.Remove(&m.due, e.hidx)
		}
	case e.hidx < 0:
		e.at = t
		heap.Push(&m.due, e)
	case !t.Equal(e.at):
		e.at = t
		heap.Fix(&m.due, e.hidx)
	}
}

// changed refreshes e's deadline and the clock timer.
func (m *Manager) changed(e *Exchange) {
	m.update(e)
	m.schedule()
}

// Receive processes a message from the session layer (4.12.5.2, 4.10.5).
func (m *Manager) Receive(in Incoming) {
	h := &in.Header
	// 4.12.5.2 step 1: no MRP on group data messages.
	if in.Group && !in.Control && (h.Reliable || h.Ack) {
		return
	}
	e := m.exchanges[key{in.Session, h.ExchangeID, !h.Initiator}]
	if e == nil {
		accept := m.accept[h.Protocol]
		if in.Duplicate || accept == nil || !h.Initiator || h.IsStandaloneAck() || len(m.exchanges) >= m.cfg.MaxExchanges ||
			m.responder[in.Session] >= m.cfg.MaxPerSession {
			// 4.10.5.2 step 2: an ephemeral exchange acknowledges and drops.
			if h.Reliable {
				m.sendAck(in.Session, h.ExchangeID, !h.Initiator, in.MessageCounter)
			}
			return
		}
		e = m.add(in.Session, h.ExchangeID, false, nil)
		if e.d = accept(e); e.d == nil {
			// The handler declined: treat the message as unsolicited and unwanted.
			m.remove(e)
			if h.Reliable {
				m.sendAck(in.Session, h.ExchangeID, !h.Initiator, in.MessageCounter)
			}
			return
		}
	}
	e.receive(&in)
	m.changed(e)
}

// schedule arms one clock timer for the earliest MRP deadline.
func (m *Manager) schedule() {
	var next time.Time
	if len(m.due) > 0 {
		next = m.due[0].at
	}
	if m.timer != nil && (next.IsZero() || !next.Equal(m.timerAt)) {
		m.timer.Stop()
		m.timer = nil
	}
	if next.IsZero() || m.timer != nil {
		return
	}
	m.timerAt = next
	m.timerGen++
	gen := m.timerGen
	m.timer = m.cfg.Clock.AfterFunc(next.Sub(m.cfg.Clock.Now()), func() {
		m.cfg.Post(func() {
			if gen == m.timerGen {
				m.fire()
			}
		})
	})
}

// fire runs the due acknowledgement and retransmission timers.
func (m *Manager) fire() {
	m.timer = nil
	now := m.cfg.Clock.Now()
	for len(m.due) > 0 && !m.due[0].at.After(now) {
		e := m.due[0]
		e.fire(now)
		m.update(e) // moves e to a later deadline or out of the heap
	}
	m.schedule()
}

func (m *Manager) jitter() uint16 {
	var b [2]byte
	if _, err := io.ReadFull(m.cfg.Rand, b[:]); err != nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b[:])
}

func (m *Manager) backoff(s Session, now time.Time, n int) time.Duration {
	p := s.PeerParams()
	i := p.IdleInterval
	if s.PeerActive(now) {
		i = p.ActiveInterval
	}
	// A peer advertising zero intervals still must not retransmit in a loop.
	return max(Backoff(i, n, m.jitter())+m.cfg.BackoffExtra, time.Millisecond)
}

// deadlines is a min-heap of exchanges by MRP deadline, ties in creation order.
type deadlines []*Exchange

func (d deadlines) Len() int { return len(d) }
func (d deadlines) Less(i, j int) bool {
	return d[i].at.Before(d[j].at) || (d[i].at.Equal(d[j].at) && d[i].seq < d[j].seq)
}
func (d deadlines) Swap(i, j int) {
	d[i], d[j] = d[j], d[i]
	d[i].hidx, d[j].hidx = i, j
}
func (d *deadlines) Push(x any) {
	e := x.(*Exchange)
	e.hidx = len(*d)
	*d = append(*d, e)
}
func (d *deadlines) Pop() any {
	old := *d
	e := old[len(old)-1]
	old[len(old)-1] = nil
	e.hidx = -1
	*d = old[:len(old)-1]
	return e
}

// sendAck sends an MRP Standalone Acknowledgement (4.12.7.1).
func (m *Manager) sendAck(s Session, id uint16, initiator bool, counter uint32) {
	h := message.ProtocolHeader{
		Initiator: initiator, Ack: true, AckCounter: counter, ExchangeID: id,
		Protocol: message.ProtocolSecureChannel, Opcode: message.OpStandaloneAck,
	}
	if msg, _, err := s.Seal(&h, nil); err == nil {
		_ = s.Transmit(msg)
	}
}

// Exchange is one conversation on a session (4.10.3).
type Exchange struct {
	m         *Manager
	s         Session
	id        uint16
	initiator bool
	d         Delegate
	closed    bool // closed by the application; kept until retransmission ends
	removed   bool
	seq       uint64    // creation order
	at        time.Time // deadline filed in the heap
	hidx      int       // index in Manager.due, -1 if absent

	// One pending retransmission (4.12.6.1) and one acknowledgement table entry (4.12.6.2).
	retx *retransmission
	ack  struct {
		valid, standaloneSent bool
		counter               uint32
		due                   time.Time
	}
}

type retransmission struct {
	msg     []byte
	counter uint32
	sends   int
	next    time.Time
}

// ID returns the Exchange ID.
func (e *Exchange) ID() uint16 { return e.id }

// Initiator reports the exchange role.
func (e *Exchange) Initiator() bool { return e.initiator }

// Session returns the session the exchange is bound to.
func (e *Exchange) Session() Session { return e.s }

// Send sends a message on the exchange (4.10.4, 4.12.5.1). Without
// NoAckRequest it is reliable: retransmitted until acknowledged or
// MaxTransmissions is reached. A Transmit error on the first attempt is returned.
func (e *Exchange) Send(p message.ProtocolID, opcode uint8, payload []byte, flags SendFlags) error {
	if e.closed {
		return ErrClosed
	}
	if e.retx != nil {
		return ErrBusy
	}
	defer e.m.changed(e)
	h := message.ProtocolHeader{
		Initiator: e.initiator, Opcode: opcode, ExchangeID: e.id, Protocol: p,
		Reliable: flags&NoAckRequest == 0,
	}
	standalone := h.IsStandaloneAck()
	if e.ack.valid {
		h.Ack, h.AckCounter = true, e.ack.counter
	}
	msg, counter, err := e.s.Seal(&h, payload)
	if err != nil {
		return err
	}
	if err := e.s.Transmit(msg); err != nil {
		return err // the ack entry stays for the next message
	}
	if h.Ack {
		if standalone {
			e.ack.standaloneSent = true
		} else {
			e.ack.valid = false
		}
	}
	if h.Reliable {
		now := e.m.cfg.Clock.Now()
		e.retx = &retransmission{msg: msg, counter: counter, sends: 1, next: now.Add(e.m.backoff(e.s, now, 0))}
	}
	return nil
}

// Close closes the exchange (4.10.5.3): a pending acknowledgement is sent now,
// and the exchange stays until its retransmission is acknowledged or given up.
// The delegate gets no more calls.
func (e *Exchange) Close() {
	if e.closed {
		return
	}
	e.closed = true
	defer e.m.changed(e)
	e.flushAck()
	e.ack.valid = false
	if e.retx == nil {
		e.m.remove(e)
	}
}

// FlushAck sends a pending acknowledgement now as a standalone ack, e.g. when the
// response will be late (CHIP ReliableMessageContext::FlushAcks).
func (e *Exchange) FlushAck() {
	if e.closed {
		return
	}
	e.flushAck()
	e.m.changed(e)
}

func (e *Exchange) flushAck() {
	if e.ack.valid && !e.ack.standaloneSent {
		e.m.sendAck(e.s, e.id, e.initiator, e.ack.counter)
		e.ack.standaloneSent = true
	}
}

func (e *Exchange) receive(in *Incoming) {
	h := &in.Header
	// Received acknowledgement processing (4.12.5.2.1).
	if h.Ack && e.retx != nil && e.retx.counter == h.AckCounter {
		e.retx = nil
		if e.closed {
			e.m.remove(e)
		}
	}
	// Standalone acknowledgement processing (4.12.5.2.2).
	if h.Reliable {
		switch {
		case in.Duplicate || e.closed:
			// Acknowledged at once; a closed exchange takes no new acknowledgement entry.
			e.m.sendAck(e.s, e.id, e.initiator, in.MessageCounter)
			if e.ack.valid && e.ack.counter == in.MessageCounter {
				e.ack.standaloneSent = true
			}
		default:
			e.flushAck()
			e.ack.valid, e.ack.standaloneSent, e.ack.counter = true, false, in.MessageCounter
			e.ack.due = e.m.cfg.Clock.Now().Add(StandaloneAckTimeout)
		}
	}
	if in.Duplicate || e.closed || h.IsStandaloneAck() || e.d == nil {
		return
	}
	e.d.OnMessage(e, h, in.Payload)
}

func (e *Exchange) deadline() (time.Time, bool) {
	var t time.Time
	if e.ack.valid && !e.ack.standaloneSent {
		t = e.ack.due
	}
	if e.retx != nil && (t.IsZero() || e.retx.next.Before(t)) {
		t = e.retx.next
	}
	return t, !t.IsZero()
}

func (e *Exchange) fire(now time.Time) {
	if e.removed {
		return
	}
	if e.ack.valid && !e.ack.standaloneSent && !now.Before(e.ack.due) {
		e.flushAck()
	}
	r := e.retx
	if r == nil || now.Before(r.next) {
		return
	}
	if r.sends >= e.m.cfg.MaxTransmissions {
		e.retx = nil
		if e.closed {
			e.m.remove(e)
		} else if e.d != nil {
			e.d.OnDeliveryFailed(e, ErrDeliveryFailed)
		}
		return
	}
	_ = e.s.Transmit(r.msg) // a failed attempt still counts (4.12.5.1 step 3.b)
	r.sends++
	r.next = now.Add(e.m.backoff(e.s, now, r.sends-1))
}

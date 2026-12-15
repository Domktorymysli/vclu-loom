package session

// Test harness: two nodes, each a session.Manager over an exchange.Manager,
// on a transport.Network with a fake clock (CHIP's LoopbackTransportManager).

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/transport"
)

var epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// testSecret is CHIP_CONFIG_TEST_SHARED_SECRET_VALUE with its terminating NUL
// (CHIPConfig.h:407, length 32 at line 421), the key of InjectPaseSessionWithTestKey.
var testSecret = []byte("Test secret for key derivation.\x00")

// seqRand returns 0, 1, 2, ... so IDs and counters are predictable.
type seqRand struct{ n byte }

func (r *seqRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.n
		r.n++
	}
	return len(p), nil
}

type world struct {
	t          *testing.T
	clk        *clock.Fake
	net        *transport.Network
	alice, bob *node
}

type node struct {
	w     *world
	addr  netip.AddrPort
	ex    *exchange.Manager
	sm    *Manager
	conn  transport.Conn
	drops []error
	got   [][]byte // payloads delivered to the test protocol
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clk: clock.NewFake(epoch), net: transport.NewNetwork()}
	w.alice, w.bob = w.newNode("fe80::a"), w.newNode("fe80::b")
	return w
}

func (w *world) newNode(addr string) *node {
	n := &node{w: w, addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 5540)}
	n.ex = exchange.NewManager(exchange.Config{Clock: w.clk, Rand: &seqRand{}})
	sm, err := NewManager(Config{Clock: w.clk, Exchanges: n.ex, Rand: &seqRand{},
		OnDrop: func(_ netip.AddrPort, err error) { n.drops = append(n.drops, err) }})
	if err != nil {
		w.t.Fatal(err)
	}
	n.sm = sm
	c, err := w.net.Listen(n.addr, sm.Receive)
	if err != nil {
		w.t.Fatal(err)
	}
	n.conn = c
	sm.Bind(c)
	n.ex.Register(message.ProtocolForTesting, func(*exchange.Exchange) exchange.Delegate { return (*recorder)(n) })
	return n
}

// recorder keeps each delivered payload and closes the exchange (CHIP's TestSessMgrCallback).
type recorder node

func (r *recorder) OnMessage(e *exchange.Exchange, _ *message.ProtocolHeader, p []byte) {
	r.got = append(r.got, append([]byte(nil), p...))
	e.Close()
}

func (r *recorder) OnDeliveryFailed(*exchange.Exchange, error) {}

// inject is InjectPaseSessionWithTestKey (SessionManager.cpp:698): an active
// session with the test keys and the peer's counter synchronised at 0.
func inject(t *testing.T, m *Manager, kind Kind, local, peerID uint16, initiator bool, peer netip.AddrPort, localNode, peerNode uint64) *Secure {
	t.Helper()
	now := m.now()
	s := &Secure{m: m, kind: kind, localID: local, created: now, lastRx: now, lastUse: now}
	m.secure[local] = s
	k, err := DeriveKeys(testSecret, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Activate(Activation{Initiator: initiator, PeerSessionID: peerID, Peer: peer, Keys: k,
		PeerParams: exchange.DefaultSessionParams(), LocalNode: localNode, PeerNode: peerNode}); err != nil {
		t.Fatal(err)
	}
	return s
}

// pasePair is CHIP's alice-to-bob (local 2, peer 1, initiator) and bob-to-alice pair.
func (w *world) pasePair() (a, b *Secure) {
	a = inject(w.t, w.alice.sm, PASE, 2, 1, true, w.bob.addr, 0, 0)
	b = inject(w.t, w.bob.sm, PASE, 1, 2, false, w.alice.addr, 0, 0)
	return a, b
}

// echoHeader is the protocol header of CHIP's Echo request on exchange 0.
func echoHeader() *message.ProtocolHeader {
	return &message.ProtocolHeader{Initiator: true, Opcode: 1, Protocol: message.ProtocolForTesting}
}

func seal(t *testing.T, s exchange.Session, payload []byte) []byte {
	t.Helper()
	msg, _, err := s.Seal(echoHeader(), payload)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// deliver sends raw bytes from one node's socket to another and flushes the network.
func (w *world) deliver(from, to *node, msg []byte) {
	if err := from.conn.Send(to.addr, msg); err != nil {
		w.t.Fatal(err)
	}
	w.net.Flush()
}

// deliverFrom injects bytes as if they came from addr.
func (n *node) deliverFrom(addr netip.AddrPort, msg []byte) {
	n.sm.Receive(transport.Packet{From: addr, To: n.addr, Data: append([]byte(nil), msg...)})
}

func (n *node) lastDrop() error {
	if len(n.drops) == 0 {
		return nil
	}
	return n.drops[len(n.drops)-1]
}

func wantDrop(t *testing.T, n *node, want error) {
	t.Helper()
	if got := n.lastDrop(); !errors.Is(got, want) {
		t.Fatalf("last drop = %v, want %v", got, want)
	}
}

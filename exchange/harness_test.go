package exchange

// Test harness: two nodes on a transport.Network with a fake clock. The
// session here stands in for the session layer (not written yet): it frames
// messages without encryption, numbers them with message.Counter and marks
// duplicates with message.Reception, using the unicast rule for a "secure"
// session and the unencrypted rule for the unsecured one.

import (
	"errors"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/transport"
)

var epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// fixedRand returns the same byte forever: 0x00 gives the minimum jitter, 0xFF the maximum.
type fixedRand byte

func (r fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

type world struct {
	t     *testing.T
	clk   *clock.Fake
	net   *transport.Network
	alice *node
	bob   *node

	dropNext int // like CHIP's loopback mNumMessagesToDrop
	dropIf   func(from *node, h message.ProtocolHeader) bool
}

type node struct {
	w     *world
	name  string
	m     *Manager
	conn  transport.Conn
	peer  *node
	sess  *testSession // to the peer
	rxLog []message.ProtocolHeader
}

type testSession struct {
	n       *node
	id      uint16 // 0: unsecured session
	counter *message.Counter
	recv    message.Reception
	synced  bool
	params  SessionParams
	lastRx  time.Time
	failTx  int // Transmit fails this many more times
}

func newWorld(t *testing.T, secure bool) *world {
	w := &world{t: t, clk: clock.NewFake(epoch), net: transport.NewNetwork()}
	w.alice, w.bob = w.newNode("alice", "fe80::a"), w.newNode("bob", "fe80::b")
	w.alice.peer, w.bob.peer = w.bob, w.alice
	var id uint16
	if secure {
		id = 0x0bb8
	}
	for _, n := range []*node{w.alice, w.bob} {
		c, _ := message.NewSessionCounter(fixedRand(0))
		n.sess = &testSession{n: n, id: id, counter: c, params: DefaultSessionParams(), lastRx: epoch}
		if secure {
			// Session establishment sets the peer's max to 0 (4.14.1.2).
			n.sess.recv, n.sess.synced = message.NewReception(0), true
		}
	}
	w.net.Drop = func(p transport.Packet) bool {
		from := w.alice
		if p.From == w.bob.conn.LocalAddr() {
			from = w.bob
		}
		_, n, err := message.DecodeHeader(p.Data)
		if err != nil {
			t.Fatal(err)
		}
		ph, _, _ := message.DecodeProtocolHeader(p.Data[n:])
		if w.dropNext > 0 {
			w.dropNext--
			return true
		}
		return w.dropIf != nil && w.dropIf(from, ph)
	}
	return w
}

func (w *world) newNode(name, addr string) *node {
	n := &node{w: w, name: name}
	n.m = NewManager(Config{Clock: w.clk, Rand: fixedRand(0)})
	c, err := w.net.Listen(netip.AddrPortFrom(netip.MustParseAddr(addr), 5540), n.receive)
	if err != nil {
		w.t.Fatal(err)
	}
	n.conn = c
	return n
}

func (n *node) receive(p transport.Packet) {
	h, hl, err := message.DecodeHeader(p.Data)
	if err != nil {
		n.w.t.Fatalf("%s: %v", n.name, err)
	}
	s := n.sess
	dup := false
	switch {
	case !s.synced:
		s.recv, s.synced = message.NewReception(h.MessageCounter), true
	case s.id == 0:
		dup = s.recv.CheckUnencrypted(h.MessageCounter) != nil
		if !dup {
			s.recv.CommitUnencrypted(h.MessageCounter)
		}
	default:
		dup = s.recv.CheckUnicast(h.MessageCounter) != nil
		if !dup {
			s.recv.CommitUnicast(h.MessageCounter)
		}
	}
	ph, pl, err := message.DecodeProtocolHeader(p.Data[hl:])
	if err != nil {
		n.w.t.Fatalf("%s: %v", n.name, err)
	}
	s.lastRx = n.w.clk.Now()
	n.rxLog = append(n.rxLog, ph)
	n.m.Receive(Incoming{Session: s, MessageCounter: h.MessageCounter, Duplicate: dup, Header: ph, Payload: p.Data[hl+pl:]})
}

func (s *testSession) Seal(h *message.ProtocolHeader, payload []byte) ([]byte, uint32, error) {
	c, err := s.counter.Next()
	if err != nil {
		return nil, 0, err
	}
	mh := message.Header{SessionID: s.id, MessageCounter: c}
	b, err := mh.Append(nil)
	if err != nil {
		return nil, 0, err
	}
	if b, err = h.Append(b); err != nil {
		return nil, 0, err
	}
	return append(b, payload...), c, nil
}

func (s *testSession) Transmit(msg []byte) error {
	if s.failTx > 0 {
		s.failTx--
		return errTransmit
	}
	return s.n.conn.Send(s.n.peer.conn.LocalAddr(), msg)
}

func (s *testSession) PeerParams() SessionParams { return s.params }

func (s *testSession) PeerActive(now time.Time) bool {
	return now.Sub(s.lastRx) < s.params.ActiveThreshold
}

// drain delivers everything in flight (CHIP's DrainAndServiceIO).
func (w *world) drain() { w.net.Flush() }

// advance moves the clock by d, firing timers in order and delivering what they send.
func (w *world) advance(d time.Duration) {
	target := w.clk.Now().Add(d)
	for i := 0; ; i++ {
		if i > 100000 {
			w.t.Fatalf("advance: timers keep firing at %v", w.clk.Now())
		}
		p := w.clk.Pending()
		if len(p) == 0 || p[0].After(target) {
			break
		}
		w.clk.Set(p[0])
		w.drain()
	}
	w.clk.Set(target)
	w.drain()
}

// until advances the clock in 1 ms steps until cond holds or limit passes (CHIP's DriveIOUntil).
func (w *world) until(limit time.Duration, cond func() bool) time.Duration {
	start := w.clk.Now()
	for !cond() && w.clk.Now().Sub(start) < limit {
		w.advance(time.Millisecond)
	}
	return w.clk.Now().Sub(start)
}

// retx counts pending retransmissions (CHIP's TestGetCountRetransTable).
func (n *node) retx() int {
	c := 0
	for _, e := range n.m.exchanges {
		if e.retx != nil {
			c++
		}
	}
	return c
}

// mockDelegate is CHIP's MockAppDelegate: it records messages and closes the
// exchange after each one unless retain is set.
type mockDelegate struct {
	received       int
	piggybackAck   bool
	retain         bool
	exchange       *Exchange
	deliveryFailed int
	payloads       [][]byte
}

func (d *mockDelegate) OnMessage(e *Exchange, h *message.ProtocolHeader, payload []byte) {
	d.received++
	d.payloads = append(d.payloads, append([]byte(nil), payload...))
	if h.Ack {
		d.piggybackAck = true
	}
	d.exchange = e
	if !d.retain {
		e.Close()
	}
}

func (d *mockDelegate) OnDeliveryFailed(*Exchange, error) { d.deliveryFailed++ }

func (d *mockDelegate) reset() { d.received, d.piggybackAck = 0, false }

// echo is the protocol of CHIP's tests (Protocols::Echo, vendor 0, ID 2 in CHIP; any registered ID will do).
var echo = message.ProtocolID{Vendor: 0, ID: 0x0004}

const (
	echoRequest  = 1
	echoResponse = 2
)

var errTransmit = errors.New("test: transmit failed")

var payload = []byte("Hello!\x00")

func (w *world) register(d *mockDelegate) {
	w.bob.m.Register(echo, func(*Exchange) Delegate { return d })
}

func (n *node) setPeer(idle, active time.Duration) {
	n.sess.params.IdleInterval, n.sess.params.ActiveInterval = idle, active
}

func must(e *Exchange, err error) *Exchange {
	if err != nil {
		panic(err)
	}
	return e
}

// open lists the node's exchanges in creation order.
func (n *node) open() []*Exchange {
	var out []*Exchange
	for _, e := range n.m.exchanges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

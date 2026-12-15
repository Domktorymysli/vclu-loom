package securechannel

// Test harness: a commissioner and a commissionee, each a session.Manager over
// an exchange.Manager, on a transport.Network with a fake clock (CHIP's
// LoopbackMessagingContext). Timers fire only in advance, so nothing sleeps.

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/transport"
)

var epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// Test Set #01 (TestPASESession.cpp:66-81).
const (
	testPasscode   = 20202021
	testIterations = 1000
)

var testSalt = []byte("SPAKE2P Key Salt")

var testVerifier = func() PasscodeVerifier {
	v, err := NewPasscodeVerifier(testPasscode, testIterations, testSalt)
	if err != nil {
		panic(err)
	}
	return v
}()

type world struct {
	t       *testing.T
	clk     *clock.Fake
	net     *transport.Network
	ctrl    *node // commissioner (CHIP's alice / pairingCommissioner)
	dev     *node // commissionee (bob / pairingAccessory)
	sniffed []sniff
	dropIf  func(s sniff) bool
	dropped int
}

type node struct {
	addr  netip.AddrPort
	ex    *exchange.Manager
	disp  *Dispatcher
	sm    *session.Manager
	conn  *hookConn
	drops []error
}

// hookConn lets a test fail chosen sends (CHIP's loopback mMessageSendError).
type hookConn struct {
	transport.Conn
	fail func(b []byte) error
}

func (c *hookConn) Send(to netip.AddrPort, b []byte) error {
	if c.fail != nil {
		if err := c.fail(b); err != nil {
			return err
		}
	}
	return c.Conn.Send(to, b)
}

// sniff is a message seen on the network: its headers, decoded when unencrypted.
type sniff struct {
	from   netip.AddrPort
	h      message.Header
	ph     message.ProtocolHeader
	body   []byte
	raw    []byte
	secure bool
	at     time.Time
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clk: clock.NewFake(epoch), net: transport.NewNetwork()}
	w.ctrl, w.dev = w.newNode("fe80::c"), w.newNode("fe80::d")
	w.net.Drop = func(p transport.Packet) bool {
		s := sniff{from: p.From, raw: append([]byte(nil), p.Data...), at: w.clk.Now()}
		h, n, err := message.DecodeHeader(p.Data)
		if err == nil {
			s.h = h
			if h.Unsecured() {
				if ph, m, err := message.DecodeProtocolHeader(p.Data[n:]); err == nil {
					s.ph, s.body = ph, append([]byte(nil), p.Data[n+m:]...)
				}
			} else {
				s.secure = true
			}
		}
		w.sniffed = append(w.sniffed, s)
		if w.dropIf != nil && w.dropIf(s) {
			w.dropped++
			return true
		}
		return false
	}
	return w
}

func (w *world) newNode(addr string) *node {
	n := &node{addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 5540)}
	n.ex = exchange.NewManager(exchange.Config{Clock: w.clk})
	n.disp = NewDispatcher(n.ex)
	sm, err := session.NewManager(session.Config{Clock: w.clk, Exchanges: n.ex,
		OnDrop: func(_ netip.AddrPort, err error) { n.drops = append(n.drops, err) }})
	if err != nil {
		w.t.Fatal(err)
	}
	n.sm = sm
	c, err := w.net.Listen(n.addr, sm.Receive)
	if err != nil {
		w.t.Fatal(err)
	}
	n.conn = &hookConn{Conn: c}
	sm.Bind(n.conn)
	return n
}

// run delivers everything and fires due timers until the network is quiet,
// at most limit of fake time (CHIP's DrainAndServiceIO plus MRP timeouts).
func (w *world) run(limit time.Duration) {
	end := w.clk.Now().Add(limit)
	for i := 0; ; i++ {
		if i > 100000 {
			w.t.Fatal("run: no quiescence")
		}
		w.net.Flush()
		p := w.clk.Pending()
		if len(p) == 0 || p[0].After(end) {
			break
		}
		w.clk.Set(p[0])
	}
	w.net.Flush()
}

// result records a PASE outcome on one side.
type result struct {
	n   int
	est Established
	err error
}

func (r *result) done(e Established, err error) { r.n++; r.est, r.err = e, err }

// device starts a responder with Test Set #01.
func (w *world) device(cfg ResponderConfig) (*Responder, *result, *[]error) {
	res, fails := &result{}, &[]error{}
	cfg.Sessions, cfg.Dispatcher, cfg.Clock = w.dev.sm, w.dev.disp, w.clk
	if cfg.Verifier.W0 == nil {
		cfg.Verifier = testVerifier
	}
	if cfg.Params == (SessionParameters{}) {
		cfg.Params = DefaultSessionParameters()
	}
	cfg.OnEstablished = func(e Established) { res.done(e, nil) }
	cfg.OnFailure = func(err error) { *fails = append(*fails, err) }
	r, err := NewResponder(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return r, res, fails
}

// pair starts an initiator towards the device.
func (w *world) pair(cfg InitiatorConfig) (*Initiator, *result, error) {
	res := &result{}
	cfg.Sessions, cfg.Exchanges, cfg.Clock, cfg.Peer = w.ctrl.sm, w.ctrl.ex, w.clk, w.dev.addr
	if cfg.Passcode == 0 {
		cfg.Passcode = testPasscode
	}
	if cfg.Params == (SessionParameters{}) {
		cfg.Params = DefaultSessionParameters()
	}
	cfg.Done = res.done
	i, err := Pair(cfg)
	return i, res, err
}

// echo exchanges an encrypted message each way on an established pair.
type echoRecorder struct{ got [][]byte }

func (r *echoRecorder) OnMessage(e *exchange.Exchange, _ *message.ProtocolHeader, p []byte) {
	r.got = append(r.got, append([]byte(nil), p...))
	e.Close()
}

func (r *echoRecorder) OnDeliveryFailed(*exchange.Exchange, error) {}

func (w *world) exchangeBothWays(a, b *session.Secure) {
	w.t.Helper()
	ra, rb := &echoRecorder{}, &echoRecorder{}
	w.ctrl.ex.Register(message.ProtocolForTesting, func(*exchange.Exchange) exchange.Delegate { return ra })
	w.dev.ex.Register(message.ProtocolForTesting, func(*exchange.Exchange) exchange.Delegate { return rb })
	for _, c := range []struct {
		s   *session.Secure
		ex  *exchange.Manager
		msg string
	}{{a, w.ctrl.ex, "to the device"}, {b, w.dev.ex, "to the commissioner"}} {
		e, err := c.ex.NewExchange(c.s, &echoRecorder{})
		if err != nil {
			w.t.Fatal(err)
		}
		if err := e.Send(message.ProtocolForTesting, 1, []byte(c.msg), 0); err != nil {
			w.t.Fatal(err)
		}
		e.Close()
	}
	w.run(time.Second)
	if len(rb.got) != 1 || string(rb.got[0]) != "to the device" || len(ra.got) != 1 || string(ra.got[0]) != "to the commissioner" {
		w.t.Fatalf("encrypted echo: device got %q, commissioner got %q; drops %v / %v", rb.got, ra.got, w.dev.drops, w.ctrl.drops)
	}
	for _, s := range w.sniffed[len(w.sniffed)-2:] {
		if !s.secure {
			w.t.Fatal("application message sent unencrypted")
		}
	}
}

// ops lists the Secure Channel opcodes sent by from, in order.
func (w *world) ops(from *node) []uint8 {
	var out []uint8
	for _, s := range w.sniffed {
		if s.from == from.addr && !s.secure && !s.ph.IsStandaloneAck() {
			out = append(out, s.ph.Opcode)
		}
	}
	return out
}

// lastStatus returns the last status report sent by from.
func (w *world) lastStatus(from *node) (StatusReport, bool) {
	for i := len(w.sniffed) - 1; i >= 0; i-- {
		s := w.sniffed[i]
		if s.from == from.addr && !s.secure && s.ph.Opcode == OpStatusReport {
			r, err := DecodeStatusReport(s.body)
			return r, err == nil
		}
	}
	return StatusReport{}, false
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error %v, want %v", got, want)
	}
}

// rawRecorder keeps what arrives on a hand-driven exchange.
type rawRecorder struct {
	ops      []uint8
	payloads [][]byte
	ex       *exchange.Exchange
}

func (r *rawRecorder) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	r.ops = append(r.ops, h.Opcode)
	r.payloads = append(r.payloads, append([]byte(nil), p...))
}

func (r *rawRecorder) OnDeliveryFailed(*exchange.Exchange, error) {}

// rawInitiator opens an unsecured exchange to the device and sends one message on it.
func (w *world) rawInitiator(op uint8, payload []byte) *rawRecorder {
	w.t.Helper()
	u, err := w.ctrl.sm.NewUnsecured(w.dev.addr)
	if err != nil {
		w.t.Fatal(err)
	}
	rec := &rawRecorder{}
	if rec.ex, err = w.ctrl.ex.NewExchange(u, rec); err != nil {
		w.t.Fatal(err)
	}
	if err := rec.ex.Send(message.ProtocolSecureChannel, op, payload, 0); err != nil {
		w.t.Fatal(err)
	}
	return rec
}

// send sends another message on the hand-driven exchange.
func (r *rawRecorder) send(t *testing.T, op uint8, payload []byte) {
	t.Helper()
	if err := r.ex.Send(message.ProtocolSecureChannel, op, payload, 0); err != nil {
		t.Fatal(err)
	}
}

func transportPacket(from, to netip.AddrPort, b []byte) transport.Packet {
	return transport.Packet{From: from, To: to, Data: append([]byte(nil), b...)}
}

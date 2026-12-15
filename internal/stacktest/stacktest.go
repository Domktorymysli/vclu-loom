// Package stacktest runs whole stacks in memory for tests: nodes with session,
// exchange and Secure Channel layers on a transport.Network with a fake clock,
// PASE between them, and a minimal Interaction Model client. Nothing sleeps.
package stacktest

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// Epoch is the fake clock's start.
var Epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// Test Set #01 (TestPASESession.cpp:66-81): passcode, iterations and salt.
const (
	Passcode   = 20202021
	Iterations = 1000
)

// Salt is the PBKDF salt of Test Set #01.
var Salt = []byte("SPAKE2P Key Salt")

// World is a fake clock and an in-memory network.
type World struct {
	T     testing.TB
	Clock *clock.Fake
	Net   *transport.Network
}

// New returns an empty world.
func New(t testing.TB) *World {
	return &World{T: t, Clock: clock.NewFake(Epoch), Net: transport.NewNetwork()}
}

// Node is one stack: sessions, exchanges and a Secure Channel dispatcher.
type Node struct {
	W     *World
	Addr  netip.AddrPort
	Ex    *exchange.Manager
	SM    *session.Manager
	Disp  *securechannel.Dispatcher
	Conn  transport.Conn
	Drops []error
}

// Node adds a node listening on addr (an IPv6 address) port 5540.
func (w *World) Node(addr string) *Node {
	n := &Node{W: w, Addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 5540)}
	n.Ex = exchange.NewManager(exchange.Config{Clock: w.Clock})
	n.Disp = securechannel.NewDispatcher(n.Ex)
	sm, err := session.NewManager(session.Config{Clock: w.Clock, Exchanges: n.Ex,
		OnDrop: func(_ netip.AddrPort, err error) { n.Drops = append(n.Drops, err) }})
	if err != nil {
		w.T.Fatal(err)
	}
	n.SM = sm
	c, err := w.Net.Listen(n.Addr, sm.Receive)
	if err != nil {
		w.T.Fatal(err)
	}
	n.Conn = c
	sm.Bind(c)
	return n
}

// Run delivers everything and fires due timers until the network is quiet or
// limit of fake time has passed.
func (w *World) Run(limit time.Duration) {
	end := w.Clock.Now().Add(limit)
	for i := 0; ; i++ {
		if i > 100000 {
			w.T.Fatal("stacktest: no quiescence")
		}
		w.Net.Flush()
		p := w.Clock.Pending()
		if len(p) == 0 || p[0].After(end) {
			break
		}
		w.Clock.Set(p[0])
	}
	w.Net.Flush()
}

// RunUntil runs in 100 ms steps until done reports true or limit has passed, so
// timers of other layers (a fail-safe) do not run ahead of the awaited event.
func (w *World) RunUntil(done func() bool, limit time.Duration) {
	end := w.Clock.Now().Add(limit)
	for !done() && w.Clock.Now().Before(end) {
		step := w.Clock.Now().Add(100 * time.Millisecond)
		w.Run(100 * time.Millisecond)
		if w.Clock.Now().Before(step) {
			w.Clock.Set(step) // nothing due: time still moves, so a silent peer ends the wait
		}
	}
}

// Pair runs PASE from ctrl to dev, where a responder must already listen, and
// returns the commissioner's session.
func (w *World) Pair(ctrl, dev *Node, passcode uint32) (*session.Secure, error) {
	var est securechannel.Established
	var perr error
	done := false
	_, err := securechannel.Pair(securechannel.InitiatorConfig{Sessions: ctrl.SM, Exchanges: ctrl.Ex, Clock: w.Clock,
		Peer: dev.Addr, Passcode: passcode, Params: securechannel.DefaultSessionParameters(),
		Done: func(e securechannel.Established, err error) { est, perr, done = e, err, true }})
	if err != nil {
		return nil, err
	}
	w.RunUntil(func() bool { return done }, 2*time.Minute)
	if !done {
		w.T.Fatal("stacktest: PASE did not finish")
	}
	return est.Session, perr
}

// Verifier is the Test Set #01 verifier.
func Verifier(t testing.TB) securechannel.PasscodeVerifier {
	v, err := securechannel.NewPasscodeVerifier(Passcode, Iterations, Salt)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Msg is an Interaction Model message received by a Call.
type Msg struct {
	Opcode  uint8
	Payload []byte
}

// Call is an Interaction Model exchange from a client node. Report chunks with
// MoreChunkedMessages get a SUCCESS StatusResponse, as a client sends (8.4.3.4).
type Call struct {
	n      *Node
	ex     *exchange.Exchange
	Got    []Msg
	Failed error
	// Hold stops the automatic StatusResponse to report chunks.
	Hold bool
}

// Request opens an exchange on s and sends one Interaction Model message.
func (n *Node) Request(s *session.Secure, op uint8, payload []byte) *Call {
	c := &Call{n: n}
	e, err := n.Ex.NewExchange(s, c)
	if err != nil {
		n.W.T.Fatal(err)
	}
	c.ex = e
	c.Send(op, payload)
	return c
}

// Send sends another message on the call's exchange.
func (c *Call) Send(op uint8, payload []byte) {
	if err := c.ex.Send(message.ProtocolInteractionModel, op, payload, 0); err != nil {
		c.n.W.T.Fatal(err)
	}
}

// Close closes the client exchange.
func (c *Call) Close() { c.ex.Close() }

func (c *Call) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	c.Got = append(c.Got, Msg{h.Opcode, append([]byte(nil), p...)})
	if h.Opcode == im.OpReportData && !c.Hold {
		if r, err := im.DecodeReportData(p); err == nil && !r.SuppressResponse {
			b, _ := im.StatusResponse{Status: im.Success}.Encode()
			_ = e.Send(message.ProtocolInteractionModel, im.OpStatusResponse, b, 0)
		}
	}
}

func (c *Call) OnDeliveryFailed(_ *exchange.Exchange, err error) { c.Failed = err }

// Last returns the last message received, failing the test if there is none.
func (c *Call) Last() Msg {
	if len(c.Got) == 0 {
		c.n.W.T.Fatal("stacktest: no response")
	}
	return c.Got[len(c.Got)-1]
}

// Reports decodes every ReportData received.
func (c *Call) Reports() []im.ReportData {
	var out []im.ReportData
	for _, m := range c.Got {
		if m.Opcode == im.OpReportData {
			r, err := im.DecodeReportData(m.Payload)
			if err != nil {
				c.n.W.T.Fatal(err)
			}
			out = append(out, r)
		}
	}
	return out
}

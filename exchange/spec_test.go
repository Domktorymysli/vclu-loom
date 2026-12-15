package exchange

// Rules of the Matter Core Specification 1.6.1, sections 4.10, 4.12 and 4.13.1,
// beyond the connectedhomeip ports in chip_test.go. Each names its section.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
)

// Table 21 (4.12.2.1): retransmission times for the default active interval,
// rounded to the millisecond as in the table.
func TestSpecTable21(t *testing.T) {
	minJ := []time.Duration{330, 330, 528, 845, 1352}
	maxJ := []time.Duration{413, 413, 660, 1056, 1690}
	minTotal := []time.Duration{330, 660, 1188, 2033, 3385}
	maxTotal := []time.Duration{413, 825, 1485, 2541, 4231}
	var sumMin, sumMax time.Duration
	for n := range 5 {
		lo, hi := Backoff(300*ms, n, 0), Backoff(300*ms, n, 0xFFFF)
		sumMin += lo
		sumMax += hi
		for _, c := range []struct {
			name      string
			got, want time.Duration
		}{
			{"min jitter", lo, minJ[n]}, {"max jitter", hi, maxJ[n]},
			{"min total", sumMin, minTotal[n]}, {"max total", sumMax, maxTotal[n]},
		} {
			if d := c.got - c.want*ms; d <= -ms || d >= ms {
				t.Errorf("transmission #%d %s: %v, table %d ms", n, c.name, c.got, c.want)
			}
		}
	}
}

// Table 22 and Table 23 defaults.
func TestSpecConstants(t *testing.T) {
	if DefaultMaxTransmissions != 5 || StandaloneAckTimeout != 200*ms || backoffThreshold != 1 {
		t.Fatal("Table 22")
	}
	if p := DefaultSessionParams(); p.IdleInterval != 500*ms || p.ActiveInterval != 300*ms || p.ActiveThreshold != 4*time.Second {
		t.Fatalf("Table 23: %+v", p)
	}
	// 1.6 base, 1.1 margin, 0.25 jitter.
	if Backoff(1000*ms, 2, 0) != 1760*ms || Backoff(1000*ms, 0, 0) != 1100*ms || Backoff(1000*ms, 0, 0x8000) != 1237500*time.Microsecond {
		t.Fatal("Table 22 fractions")
	}
}

// 4.12.2.1: the base interval is the peer's active interval while
// PeerActiveMode holds, the idle interval otherwise, times the margin.
func TestSpecBaseInterval(t *testing.T) {
	for _, active := range []bool{true, false} {
		w := newWorld(t, true)
		w.alice.setPeer(1000*ms, 200*ms)
		if !active {
			w.advance(w.alice.sess.params.ActiveThreshold) // nothing heard from Bob since the session started
		}
		w.dropNext = 1
		e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
		_ = e.Send(echo, echoRequest, payload, 0)
		w.drain()
		want := 220 * ms
		if !active {
			want = 1100 * ms
		}
		if d := w.until(2*time.Second, func() bool { return w.net.Sent >= 2 }); d != want {
			t.Fatalf("active %v: retransmitted after %v, want %v", active, d, want)
		}
	}
}

// 4.10.2: the first Exchange ID is random, the next ones count up and wrap.
func TestSpecExchangeID(t *testing.T) {
	w := newWorld(t, true)
	m := NewManager(Config{Clock: w.clk, Rand: fixedRand(0xFF)})
	ids := []uint16{}
	for range 3 {
		ids = append(ids, must(m.NewExchange(w.alice.sess, nil)).ID())
	}
	if ids[0] != 0xFFFF || ids[1] != 0 || ids[2] != 1 {
		t.Fatalf("%v", ids)
	}
	// An ID still open on the session is skipped.
	m.nextID = ids[1]
	if id := must(m.NewExchange(w.alice.sess, nil)).ID(); id != 2 {
		t.Fatalf("reused %d", id)
	}
}

// 4.10.4: the initiator sets the I flag on every message, the responder never;
// 4.12.7.1: a standalone ack has an empty payload, A set, R clear, opcode 0x10 of Secure Channel.
func TestSpecFlagsAndStandaloneAck(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{retain: true}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	w.advance(StandaloneAckTimeout)
	_ = recv.exchange.Send(echo, echoResponse, payload, NoAckRequest)
	w.drain()
	if len(w.bob.rxLog) != 1 || len(w.alice.rxLog) != 2 {
		t.Fatalf("logs %d %d", len(w.bob.rxLog), len(w.alice.rxLog))
	}
	if req := w.bob.rxLog[0]; !req.Initiator || !req.Reliable {
		t.Fatalf("request %+v", req)
	}
	ack := w.alice.rxLog[0]
	if ack.Initiator || !ack.Ack || ack.Reliable || !ack.IsStandaloneAck() || ack.ExchangeID != e.ID() {
		t.Fatalf("standalone ack %+v", ack)
	}
	if resp := w.alice.rxLog[1]; resp.Initiator || resp.Reliable {
		t.Fatalf("response %+v", resp)
	}
	if w.clk.Now().Sub(epoch) != StandaloneAckTimeout {
		t.Fatal("clock")
	}
}

// 4.12.5.2.2 step 1.b.i: a second reliable message while an ack is pending
// sends a standalone ack for the first at once and takes its place.
func TestSpecSecondPendingAck(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{retain: true}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	first := recv.exchange.ack.counter
	// Alice's request is acknowledged only by Bob's timer; inject a second
	// reliable message on the same exchange as the session layer would.
	w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: first + 1,
		Header: message.ProtocolHeader{Initiator: true, Reliable: true, ExchangeID: e.ID(), Protocol: echo, Opcode: echoRequest}})
	w.drain()
	if len(w.alice.rxLog) != 1 || !w.alice.rxLog[0].IsStandaloneAck() || w.alice.rxLog[0].AckCounter != first {
		t.Fatalf("no immediate ack for %d: %+v", first, w.alice.rxLog)
	}
	if !recv.exchange.ack.valid || recv.exchange.ack.counter != first+1 || recv.exchange.ack.standaloneSent {
		t.Fatal("entry not replaced")
	}
}

// 4.12.5.2.2 step 1.b: the ack MAY go out before MRP_STANDALONE_ACK_TIMEOUT; FlushAck
// sends it at once (a slow command, CHIP FlushAcksRightAwayOnSlowCommand) and the timer
// sends no second one. The later response repeats the ack piggybacked.
func TestSpecFlushAck(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{retain: true}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	recv.exchange.FlushAck()
	w.drain()
	if len(w.alice.rxLog) != 1 || !w.alice.rxLog[0].IsStandaloneAck() || w.clk.Now() != epoch {
		t.Fatalf("no immediate ack: %+v", w.alice.rxLog)
	}
	if e.retx != nil {
		t.Fatal("request still awaiting its ack")
	}
	w.advance(time.Second)
	if len(w.alice.rxLog) != 1 {
		t.Fatalf("second standalone ack: %+v", w.alice.rxLog)
	}
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if r := w.alice.rxLog[1]; r.IsStandaloneAck() || !r.Ack {
		t.Fatalf("response %+v", r)
	}
	recv.exchange.Close()
	recv.exchange.FlushAck() // closed: nothing
	w.advance(time.Second)   // Alice's ack of the response
	if w.bob.m.Count() != 0 || w.alice.m.Count() != 1 {
		t.Fatalf("exchanges %d %d", w.bob.m.Count(), w.alice.m.Count())
	}
}

// 4.10: no message is accepted while a reliable one is pending; none after Close.
func TestSpecSendStates(t *testing.T) {
	w := newWorld(t, true)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	w.dropNext = 1
	_ = e.Send(echo, echoRequest, payload, 0)
	if err := e.Send(echo, echoRequest, payload, NoAckRequest); !errors.Is(err, ErrBusy) {
		t.Fatalf("second send: %v", err)
	}
	e.Close()
	if err := e.Send(echo, echoRequest, payload, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("send after close: %v", err)
	}
}

// 4.12.2: at most MRP_MAX_TRANSMISSIONS attempts, then the application is told;
// the sender may choose the number. A closed exchange goes away silently (4.10.5.3).
func TestSpecMaxTransmissions(t *testing.T) {
	for _, tc := range []struct {
		max    int
		closed bool
	}{{0, false}, {3, false}, {5, true}} {
		w := newWorld(t, true)
		w.alice.m.cfg.MaxTransmissions = tc.max
		if tc.max == 0 {
			w.alice.m.cfg.MaxTransmissions = DefaultMaxTransmissions
		}
		w.dropIf = func(*node, message.ProtocolHeader) bool { return true }
		d := &mockDelegate{}
		e := must(w.alice.m.NewExchange(w.alice.sess, d))
		_ = e.Send(echo, echoRequest, payload, 0)
		if tc.closed {
			e.Close()
		}
		w.advance(time.Minute)
		want := w.alice.m.cfg.MaxTransmissions
		if w.net.Sent != want || w.alice.retx() != 0 {
			t.Fatalf("max %d: sent %d", want, w.net.Sent)
		}
		if tc.closed {
			if d.deliveryFailed != 0 || len(w.alice.m.exchanges) != 0 {
				t.Fatal("closed exchange: callback or leftover")
			}
		} else if d.deliveryFailed != 1 {
			t.Fatalf("max %d: failures %d", want, d.deliveryFailed)
		}
	}
}

// 4.10.5.1 matching and 4.10.5.2 unsolicited processing.
func TestSpecUnsolicited(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	in := func(c uint32, h message.ProtocolHeader, dup bool) {
		w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: c, Duplicate: dup, Header: h})
		w.drain()
	}
	// No I flag: no new exchange; R gets an ephemeral ack (step 2).
	in(10, message.ProtocolHeader{Reliable: true, ExchangeID: 7, Protocol: echo}, false)
	// Duplicate of a registered protocol with I: not a new exchange either.
	in(11, message.ProtocolHeader{Initiator: true, Reliable: true, ExchangeID: 8, Protocol: echo}, true)
	// Unregistered protocol without R: dropped, nothing sent (step 3).
	in(12, message.ProtocolHeader{Initiator: true, ExchangeID: 9, Protocol: message.ProtocolBDX}, false)
	if recv.received != 0 || len(w.bob.m.exchanges) != 0 || len(w.alice.rxLog) != 2 {
		t.Fatalf("received %d, exchanges %d, acks %d", recv.received, len(w.bob.m.exchanges), len(w.alice.rxLog))
	}
	if a := w.alice.rxLog[0]; !a.IsStandaloneAck() || a.AckCounter != 10 || !a.Initiator || a.ExchangeID != 7 {
		t.Fatalf("ephemeral ack %+v", a) // role is the inverse of the message's I flag
	}
	// A new exchange, then a message with the same ID but the I flag clear does not match it.
	in(13, message.ProtocolHeader{Initiator: true, ExchangeID: 20, Protocol: echo}, false)
	in(14, message.ProtocolHeader{ExchangeID: 20, Protocol: echo}, false)
	if recv.received != 1 || len(w.bob.m.exchanges) != 1 || w.bob.open()[0].Initiator() {
		t.Fatalf("received %d", recv.received)
	}
}

// A handler that declines leaves no exchange behind; a reliable message is still acknowledged.
func TestDeclinedExchange(t *testing.T) {
	w := newWorld(t, true)
	w.bob.m.Register(echo, func(*Exchange) Delegate { return nil })
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if len(w.bob.m.exchanges) != 0 || w.alice.retx() != 0 || w.net.Sent != 2 {
		t.Fatalf("exchanges %d, retx %d, sent %d", len(w.bob.m.exchanges), w.alice.retx(), w.net.Sent)
	}
}

// 4.12.5.2 step 1: R or A on a group data message (C flag clear) drops it; control messages pass.
func TestSpecGroupReliability(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	h := message.ProtocolHeader{Initiator: true, Reliable: true, ExchangeID: 1, Protocol: echo}
	w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: 1, Group: true, Header: h})
	h.Reliable, h.Ack, h.ExchangeID = false, true, 2
	w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: 2, Group: true, Header: h})
	w.drain()
	if recv.received != 0 || w.net.Sent != 0 {
		t.Fatal("group data message with MRP flags processed")
	}
	h.Ack, h.Reliable, h.ExchangeID = false, true, 3
	w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: 3, Group: true, Control: true, Header: h})
	if recv.received != 1 {
		t.Fatal("group control message dropped")
	}
}

// 4.10.5.3: Close sends a pending ack at once; the exchange stays until its
// retransmission ends and passes nothing up meanwhile.
func TestSpecClose(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	w.dropNext = 1 // Bob's response is lost once
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	sent := w.net.Sent
	recv.exchange.Close()
	if w.net.Sent != sent || len(w.bob.m.exchanges) != 1 {
		t.Fatal("ack already piggybacked: Close sends nothing and keeps the exchange")
	}
	w.until(time.Second, func() bool { return len(w.bob.m.exchanges) == 0 })
	if len(w.bob.m.exchanges) != 0 || recv.received != 1 {
		t.Fatal("closed exchange not removed after its retransmission")
	}
}

// Design decision 1: timer callbacks reach the node loop through Config.Post;
// one posted after its timer was replaced does nothing.
func TestPostDefersTimers(t *testing.T) {
	w := newWorld(t, true)
	var posted []func()
	w.alice.m.cfg.Post = func(f func()) { posted = append(posted, f) }
	w.dropIf = func(*node, message.ProtocolHeader) bool { return true }
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.advance(time.Second)
	if w.net.Sent != 1 || len(posted) != 1 {
		t.Fatalf("sent %d, posted %d: the timer ran outside the loop", w.net.Sent, len(posted))
	}
	stale := posted[0]
	posted = nil
	w.alice.m.timerGen++ // as if the timer had been replaced meanwhile
	stale()
	if w.net.Sent != 1 {
		t.Fatal("stale callback retransmitted")
	}
	w.alice.m.timer = nil
	w.alice.m.schedule()
	w.advance(0)
	for _, f := range posted {
		f()
	}
	if w.net.Sent != 2 {
		t.Fatalf("sent %d after the loop ran the callback", w.net.Sent)
	}
}

// 4.12.5.1.1: a piggybacked ack leaves the table only with a message that was
// sent; a failed Transmit keeps it for the next message.
func TestSpecPiggybackSurvivesFailedTransmit(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	w.bob.sess.failTx = 1
	if err := recv.exchange.Send(echo, echoResponse, payload, 0); !errors.Is(err, errTransmit) {
		t.Fatalf("send: %v", err)
	}
	if !recv.exchange.ack.valid {
		t.Fatal("ack entry lost with the failed message")
	}
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if last := w.alice.rxLog[len(w.alice.rxLog)-1]; !last.Ack || w.alice.retx() != 0 {
		t.Fatalf("retry did not carry the ack: %+v", last)
	}
	recv.exchange.Close()
}

// Review finding 1: unsolicited messages with fresh Exchange IDs cannot open
// more than MaxExchanges; past that they get the ephemeral ack-and-drop path,
// and NewExchange refuses.
func TestMaxExchanges(t *testing.T) {
	w := newWorld(t, true)
	if DefaultMaxExchanges < 16 {
		t.Fatal("default below CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS")
	}
	w.bob.m.cfg.MaxExchanges = 4
	recv := &mockDelegate{retain: true}
	w.register(recv)
	for id := range uint16(6) {
		w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: uint32(100 + id),
			Header: message.ProtocolHeader{Initiator: true, Reliable: true, ExchangeID: id, Protocol: echo}})
	}
	w.drain()
	if n := len(w.bob.m.exchanges); n != 4 || recv.received != 4 {
		t.Fatalf("%d exchanges, %d delivered", n, recv.received)
	}
	if acks := len(w.alice.rxLog); acks != 2 {
		t.Fatalf("%d immediate acks for the refused messages, want 2", acks)
	}
	if _, err := w.bob.m.NewExchange(w.bob.sess, &mockDelegate{}); !errors.Is(err, ErrTooManyExchanges) {
		t.Fatalf("NewExchange when full: %v", err)
	}
	recv.exchange.Close()
	if _, err := w.bob.m.NewExchange(w.bob.sess, &mockDelegate{}); err != nil {
		t.Fatal(err)
	}
}

// A peer advertising zero intervals still gets at least 1 ms between attempts.
func TestZeroIntervalsFloor(t *testing.T) {
	w := newWorld(t, true)
	w.alice.setPeer(0, 0)
	w.dropIf = func(*node, message.ProtocolHeader) bool { return true }
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.advance(time.Millisecond - 1)
	if w.net.Sent != 1 {
		t.Fatalf("sent %d within the first millisecond", w.net.Sent)
	}
}

// Open tells the session layer whether a session still carries an exchange,
// closed ones awaiting an acknowledgement included.
func TestOpen(t *testing.T) {
	w := newWorld(t, false)
	w.register(&mockDelegate{})
	m, s := w.alice.m, w.alice.sess
	if m.Open(s) {
		t.Fatal("open before any exchange")
	}
	e := must(m.NewExchange(s, &mockDelegate{retain: true}))
	if !m.Open(s) || m.Open(w.bob.sess) {
		t.Fatal("Open after NewExchange")
	}
	if err := e.Send(echo, echoRequest, payload, 0); err != nil {
		t.Fatal(err)
	}
	e.Close()
	if !m.Open(s) {
		t.Fatal("closed exchange awaiting its ack not reported")
	}
	w.drain()
	if m.Open(s) {
		t.Fatal("open after the ack")
	}
}

// One session cannot hold more than MaxPerSession responder exchanges; another session still gets in.
func TestMaxPerSession(t *testing.T) {
	w := newWorld(t, true)
	w.bob.m.cfg.MaxPerSession = 3
	recv := &mockDelegate{retain: true}
	w.register(recv)
	for id := range uint16(5) {
		w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: uint32(100 + id),
			Header: message.ProtocolHeader{Initiator: true, Reliable: true, ExchangeID: id, Protocol: echo}})
	}
	w.drain()
	if n := len(w.bob.m.exchanges); n != 3 || recv.received != 3 {
		t.Fatalf("%d exchanges, %d delivered", n, recv.received)
	}
	other := &testSession{n: w.bob, id: 7, counter: w.bob.sess.counter, params: DefaultSessionParams(), lastRx: epoch}
	w.bob.m.Receive(Incoming{Session: other, MessageCounter: 1,
		Header: message.ProtocolHeader{Initiator: true, ExchangeID: 9, Protocol: echo}})
	if recv.received != 4 {
		t.Fatal("another session refused")
	}
	recv.exchange.Close()
	if w.bob.m.responder[other] != 0 {
		t.Fatal("count kept after close")
	}
}

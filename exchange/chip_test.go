package exchange

// Ports of connectedhomeip src/messaging/tests/TestReliableMessageProtocol.cpp,
// TestExchangeMgr.cpp and TestExchange.cpp at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0. CHIP drives real time with
// tolerances; here the fake clock and fixed jitter give exact times. CHIP's
// "drop the ack" hook (taking the pending ack) becomes a lost packet.
// CONFORMANCE.md lists every test.

import (
	"bytes"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
)

const ms = time.Millisecond

// TestReliableMessageProtocol.cpp:225 theBackoffComplianceTestVector
var backoffVectors = []struct {
	line     int
	n        int
	base     time.Duration
	min, max time.Duration
}{
	{234, 0, 300 * ms, 330 * ms, 413 * ms},
	{240, 1, 300 * ms, 330 * ms, 413 * ms},
	{246, 2, 300 * ms, 528 * ms, 661 * ms},
	{252, 3, 300 * ms, 844 * ms, 1057 * ms},
	{258, 4, 300 * ms, 1351 * ms, 1691 * ms},
	{264, 5, 300 * ms, 2162 * ms, 2705 * ms},
	{270, 6, 300 * ms, 2162 * ms, 2705 * ms},
	{276, 0, 4000 * ms, 4400 * ms, 5503 * ms},
	{282, 1, 4000 * ms, 4400 * ms, 5503 * ms},
	{288, 2, 4000 * ms, 7040 * ms, 8805 * ms},
	{294, 3, 4000 * ms, 11264 * ms, 14088 * ms},
	{300, 4, 4000 * ms, 18022 * ms, 22541 * ms},
	{306, 5, 4000 * ms, 28835 * ms, 36065 * ms},
	{312, 6, 4000 * ms, 28835 * ms, 36065 * ms},
	{318, 4, 3600000 * ms, 16220160 * ms, 20286001 * ms},
}

// TestReliableMessageProtocol.cpp:325 CheckGetBackoffImpl, run by CheckGetBackoff (2147)
// and CheckGetBackoffAdditionalTime (2152): every jitter from the extremes and a sweep stays in bounds.
func TestCHIPGetBackoff(t *testing.T) {
	for _, extra := range []time.Duration{0, time.Second} {
		for _, v := range backoffVectors {
			for j := 0; j <= 0xFFFF; j += 0x101 {
				got := Backoff(v.base, v.n, uint16(j)) + extra
				if got < v.min+extra || got > v.max+extra {
					t.Fatalf("line %d jitter %#x extra %v: %v not in [%v, %v]", v.line, j, extra, got, v.min, v.max)
				}
			}
		}
	}
	// The extra time reaches the retransmission timer (SetAdditionalMRPBackoffTime).
	w := newWorld(t, true)
	w.alice.m.cfg.BackoffExtra = time.Second
	w.dropNext = 1
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if d := w.until(5*time.Second, func() bool { return w.net.Sent >= 2 }); d != 1330*ms {
		t.Fatalf("retransmitted after %v, want 1.33 s", d)
	}
}

// TestReliableMessageProtocol.cpp:355 CheckAddClearRetrans: the retransmission
// table gets an entry on a reliable send and loses it on the ack.
func TestCHIPAddClearRetrans(t *testing.T) {
	w := newWorld(t, true)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	if err := e.Send(echo, echoRequest, payload, 0); err != nil {
		t.Fatal(err)
	}
	if w.alice.retx() != 1 {
		t.Fatal("no entry")
	}
	w.drain() // Bob has no handler: the ephemeral exchange acks at once
	if w.alice.retx() != 0 {
		t.Fatal("entry not cleared")
	}
	e.Close()
}

// TestReliableMessageProtocol.cpp:402 CheckResendApplicationMessage: four
// transmissions lost, the fifth acknowledged, with the backoff of each attempt.
func TestCHIPResendApplicationMessage(t *testing.T) {
	w := newWorld(t, true)
	w.alice.setPeer(300*ms, 300*ms)
	w.dropNext = 4
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{retain: true}))
	if err := e.Send(echo, echoRequest, payload, 0); err != nil {
		t.Fatal(err)
	}
	w.drain()
	if w.dropNext != 3 || w.net.Dropped != 1 || w.alice.retx() != 1 {
		t.Fatalf("line 433: dropped %d", w.net.Dropped)
	}
	// Minimum jitter: exactly the lower bounds of the vectors (lines 446-509).
	for i, want := range []time.Duration{330 * ms, 330 * ms, 528 * ms, 844800 * time.Microsecond} {
		sent := w.net.Sent
		if d := w.until(2*time.Second, func() bool { return w.net.Sent > sent }); d.Round(ms) != want.Round(ms) {
			t.Fatalf("attempt #%d timed out after %v, want %v", i+1, d, want)
		}
	}
	if w.net.Sent < 5 || w.net.Dropped != 4 || w.alice.retx() != 0 {
		t.Fatalf("line 514: sent %d dropped %d retx %d", w.net.Sent, w.net.Dropped, w.alice.retx())
	}
	e.Close()
}

// TestReliableMessageProtocol.cpp:518 CheckCloseExchangeAndResendApplicationMessage:
// a closed exchange keeps retransmitting until acknowledged.
func TestCHIPCloseExchangeAndResend(t *testing.T) {
	w := newWorld(t, true)
	w.alice.setPeer(64*ms, 64*ms)
	w.dropNext = 2
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	e.Close() // CHIP closes after a send that expects no response
	w.drain()
	if w.net.Dropped != 1 || w.alice.retx() != 1 {
		t.Fatal("line 557")
	}
	w.until(time.Second, func() bool { return w.net.Sent >= 2 })
	if w.net.Sent != 2 || w.net.Dropped != 2 || w.alice.retx() != 1 {
		t.Fatal("line 566")
	}
	w.until(time.Second, func() bool { return w.net.Sent >= 3 })
	if w.net.Sent < 3 || w.net.Dropped != 2 || w.alice.retx() != 0 || len(w.alice.m.exchanges) != 0 {
		t.Fatalf("line 573: retx %d, exchanges %d", w.alice.retx(), len(w.alice.m.exchanges))
	}
}

// TestReliableMessageProtocol.cpp:576 CheckFailedMessageRetainOnSend: a message
// sent outside MRP is not retransmitted.
func TestCHIPFailedMessageRetainOnSend(t *testing.T) {
	w := newWorld(t, true)
	w.alice.setPeer(64*ms, 64*ms)
	w.dropNext = 1
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, NoAckRequest)
	w.drain()
	w.advance(time.Second)
	if w.net.Dropped != 1 || w.net.Sent != 1 || w.alice.retx() != 0 {
		t.Fatal("line 615")
	}
}

// resendWithPeerExchange is CheckResendApplicationMessageWithPeerExchange (656)
// and, unsecured, CheckResendSessionEstablishmentMessageWithPeerExchange (874).
func resendWithPeerExchange(t *testing.T, secure bool) {
	w := newWorld(t, secure)
	recv := &mockDelegate{}
	w.register(recv)
	w.alice.setPeer(64*ms, 64*ms)
	w.dropNext = 1
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Dropped != 1 || w.alice.retx() != 1 || recv.received != 0 {
		t.Fatal("dropped message")
	}
	w.until(time.Second, func() bool { return w.net.Sent >= 2 })
	if w.net.Dropped != 1 || w.alice.retx() != 0 || recv.received != 1 || !bytes.Equal(recv.payloads[0], payload) {
		t.Fatalf("retransmission: retx %d received %d", w.alice.retx(), recv.received)
	}
}

func TestCHIPResendApplicationMessageWithPeerExchange(t *testing.T) { resendWithPeerExchange(t, true) }

func TestCHIPResendSessionEstablishmentMessageWithPeerExchange(t *testing.T) {
	resendWithPeerExchange(t, false)
}

// dropBobsAcks loses Bob's standalone acks while on is set.
func dropBobsAcks(w *world, on *bool) {
	w.dropIf = func(from *node, h message.ProtocolHeader) bool {
		return *on && from == w.bob && h.IsStandaloneAck()
	}
}

// TestReliableMessageProtocol.cpp:714 CheckDuplicateMessageClosedExchange: the
// receiver closes its exchange and its ack is lost; the retransmission is
// acknowledged by an ephemeral exchange and not delivered again.
func TestCHIPDuplicateMessageClosedExchange(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{}
	w.register(recv)
	w.alice.setPeer(64*ms, 64*ms)
	drop := true
	dropBobsAcks(w, &drop)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	// CHIP takes the ack (sent 1); here closing flushes it and it is lost (sent 2).
	if w.net.Sent != 2 || w.net.Dropped != 1 || w.alice.retx() != 1 || recv.received != 1 {
		t.Fatalf("line 759: sent %d", w.net.Sent)
	}
	drop = false
	w.bob.m.Unregister(echo)
	w.until(time.Second, func() bool { return w.net.Sent >= 4 })
	if w.net.Sent != 4 || w.alice.retx() != 0 || recv.received != 1 {
		t.Fatalf("line 774: sent %d retx %d received %d", w.net.Sent, w.alice.retx(), recv.received)
	}
}

// TestReliableMessageProtocol.cpp:779 CheckDuplicateOldMessageClosedExchange:
// as above, but 34 newer messages push the original out of the counter window
// first; the retransmission is still a duplicate and still acknowledged.
func TestCHIPDuplicateOldMessageClosedExchange(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{}
	w.register(recv)
	w.alice.setPeer(64*ms, 64*ms)
	drop := true
	dropBobsAcks(w, &drop)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.alice.retx() != 1 {
		t.Fatal("line 824")
	}
	extra := message.WindowSize + 2
	for i := range extra {
		ne := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
		if err := ne.Send(echo, echoRequest, payload, NoAckRequest); err != nil {
			t.Fatal(err)
		}
		ne.Close()
		w.drain()
		if w.net.Sent != 2+i+1 || w.alice.retx() != 1 {
			t.Fatalf("line 852: sent %d", w.net.Sent)
		}
	}
	drop = false
	w.bob.m.Unregister(echo)
	w.until(time.Second, func() bool { return w.net.Sent >= 4+extra })
	if w.net.Sent != 4+extra || w.alice.retx() != 0 || recv.received != 1+extra {
		t.Fatalf("line 870: sent %d retx %d received %d", w.net.Sent, w.alice.retx(), recv.received)
	}
}

// TestReliableMessageProtocol.cpp:930 CheckDuplicateMessage: the receiver keeps
// its exchange; the retransmission is a duplicate, acknowledged at once and not delivered.
func TestCHIPDuplicateMessage(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	w.alice.setPeer(64*ms, 64*ms)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || w.alice.retx() != 1 {
		t.Fatal("line 966")
	}
	w.bob.m.Unregister(echo)
	// The retransmission (70.4 ms) comes before Bob's ack timer (200 ms).
	w.until(time.Second, func() bool { return w.net.Sent >= 3 })
	w.advance(time.Second) // Bob's ack entry is marked sent: nothing more goes out
	if w.net.Sent != 3 || w.alice.retx() != 0 || recv.received != 1 {
		t.Fatalf("line 992: sent %d", w.net.Sent)
	}
	recv.exchange.Close()
}

// TestReliableMessageProtocol.cpp:998 CheckReceiveAfterStandaloneAck
func TestCHIPReceiveAfterStandaloneAck(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{}
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || recv.received != 1 || w.alice.retx() != 1 || !recv.exchange.ack.valid {
		t.Fatal("line 1042")
	}
	w.advance(StandaloneAckTimeout) // CHIP calls SendStandaloneAckMessage; the spec timer does it here
	if w.net.Sent != 2 || send.received != 0 || w.alice.retx() != 0 {
		t.Fatalf("line 1056: sent %d", w.net.Sent)
	}
	if err := recv.exchange.Send(echo, echoResponse, payload, 0); err != nil {
		t.Fatal(err)
	}
	w.drain()
	if w.net.Sent != 4 || send.received != 1 || w.alice.retx()+w.bob.retx() != 0 {
		t.Fatalf("line 1073: sent %d", w.net.Sent)
	}
}

// TestReliableMessageProtocol.cpp:1084 CheckPiggybackAfterPiggyback
func TestCHIPPiggybackAfterPiggyback(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{retain: true}
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || recv.received != 1 || w.alice.retx() != 1 || send.received != 0 {
		t.Fatal("line 1130")
	}
	_ = recv.exchange.Send(echo, echoResponse, payload, NoAckRequest)
	w.drain()
	if w.net.Sent != 2 || send.received != 1 || !send.piggybackAck || w.alice.retx() != 0 {
		t.Fatal("line 1152")
	}
	recv.reset()
	send.reset()
	_ = e.Send(echo, echoRequest, payload, NoAckRequest)
	w.drain()
	if w.net.Sent != 3 || recv.received != 1 || w.alice.retx() != 0 {
		t.Fatal("line 1172")
	}
	recv.retain, send.retain = false, false
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if w.net.Sent != 5 || send.received != 1 {
		t.Fatalf("line 1194: sent %d", w.net.Sent)
	}
	// Deliberate difference: CHIP expects a piggybacked ack here because it keeps
	// re-sending the last acknowledged counter; spec 4.12.5.1.1 step 2.b removed that
	// entry with the first piggyback, and the unreliable request left none.
	if send.piggybackAck {
		t.Fatal("line 1199: stale ack counter piggybacked")
	}
	recv.exchange.Close()
	if w.alice.retx()+w.bob.retx() != 0 {
		t.Fatal("line 1207")
	}
}

// TestReliableMessageProtocol.cpp:1211 CheckSendUnsolicitedStandaloneAckMessage:
// a standalone ack that asks for an ack is acknowledged and goes no further.
func TestCHIPSendUnsolicitedStandaloneAck(t *testing.T) {
	w := newWorld(t, true)
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	if err := e.Send(message.ProtocolSecureChannel, message.OpStandaloneAck, nil, 0); err != nil {
		t.Fatal(err)
	}
	e.Close()
	w.drain()
	if w.net.Sent != 2 || w.alice.retx() != 0 || len(w.bob.m.exchanges) != 0 {
		t.Fatalf("line 1250: sent %d", w.net.Sent)
	}
}

// TestReliableMessageProtocol.cpp:1276 CheckMessageAfterClosed: command,
// response, status response with the responder closing after its response.
func TestCHIPMessageAfterClosed(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{retain: true}
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || recv.received != 1 || recv.piggybackAck || w.alice.retx() != 1 || send.received != 0 {
		t.Fatal("line 1339")
	}
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	recv.exchange.Close() // CHIP closes after a send that expects no response
	w.drain()
	if w.net.Sent != 2 || send.received != 1 || !send.piggybackAck || w.bob.retx() != 1 || w.alice.retx() != 0 {
		t.Fatal("line 1365")
	}
	recv.reset()
	send.reset()
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 4 || recv.received != 0 || w.alice.retx()+w.bob.retx() != 0 || len(w.bob.m.exchanges) != 0 {
		t.Fatalf("line 1393: sent %d", w.net.Sent)
	}
	e.Close()
}

// TestReliableMessageProtocol.cpp:1397 CheckLostResponseWithPiggyback
func TestCHIPLostResponseWithPiggyback(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{}
	w.alice.setPeer(64*ms, 64*ms)
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || recv.received != 1 || send.received != 0 || w.alice.retx() != 1 || !recv.exchange.ack.valid {
		t.Fatal("line 1460")
	}
	w.bob.setPeer(256*ms, 256*ms)
	w.dropNext = 1
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if w.net.Sent != 2 || w.net.Dropped != 1 || send.received != 0 || w.alice.retx()+w.bob.retx() != 2 {
		t.Fatal("line 1495")
	}
	recv.reset()
	w.until(time.Second, func() bool { return w.net.Sent >= 4 })
	// The fake clock makes CHIP's "4 or 6" exact: Alice's 70.4 ms comes before Bob's 281.6 ms.
	if w.net.Sent != 4 || send.received != 0 || recv.received != 0 || w.alice.retx()+w.bob.retx() != 1 {
		t.Fatalf("line 1516: sent %d", w.net.Sent)
	}
	w.until(time.Second, func() bool { return w.net.Sent >= 6 })
	if w.net.Sent != 6 || w.net.Dropped != 1 || send.received != 1 || w.alice.retx()+w.bob.retx() != 0 {
		t.Fatalf("line 1540: sent %d", w.net.Sent)
	}
}

// TestReliableMessageProtocol.cpp:1545 CheckIsPeerActiveNotInitiator
func TestCHIPIsPeerActiveNotInitiator(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{retain: true}
	w.alice.setPeer(time.Second, time.Second)
	w.dropNext = 1
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	w.advance(500 * ms)
	if w.net.Sent != 1 || recv.received != 0 {
		t.Fatal("line 1603: retransmitted before the idle interval")
	}
	w.until(2*time.Second, func() bool { return w.net.Sent >= 2 })
	if w.net.Sent != 2 || recv.received != 1 {
		t.Fatal("line 1612")
	}
	if !w.bob.sess.PeerActive(w.clk.Now()) {
		t.Fatal("line 1617: Bob does not see Alice active")
	}
	w.bob.setPeer(time.Second, 100*ms)
	recv.retain, send.retain = false, false
	w.dropNext = 1
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if w.net.Dropped != 2 || w.net.Sent != 3 || send.received != 0 {
		t.Fatal("line 1636")
	}
	w.until(500*ms, func() bool { return w.net.Sent >= 4 })
	if send.received != 1 || w.net.Sent != 5 {
		t.Fatalf("line 1642: sent %d", w.net.Sent)
	}
	recv.exchange.Close()
}

// icdPeer is MakeICDLikeMRPConfig (line 1699): SII 1500 ms, SAI 100 ms.
func icdPeer(n *node, sat time.Duration) {
	n.sess.params = SessionParams{IdleInterval: 1500 * ms, ActiveInterval: 100 * ms, ActiveThreshold: sat}
}

// TestReliableMessageProtocol.cpp:1753 CheckICDPeerRetxUsesIdleBackoffAfterSATExpiry and
// 1854 CheckICDPeerRetxUsesActiveBackoffWithinSATWindow.
func TestCHIPICDPeerRetx(t *testing.T) {
	for _, tc := range []struct {
		line     int
		sat      time.Duration
		wait     time.Duration
		min, max time.Duration
	}{
		{1753, 50 * ms, 200 * ms, 1500*ms - 50*ms, 3 * time.Second},
		{1854, 2000 * ms, 0, 0, 1200 * ms},
	} {
		w := newWorld(t, true)
		recv := &mockDelegate{retain: true}
		w.register(recv)
		send := &mockDelegate{retain: true}
		e := must(w.alice.m.NewExchange(w.alice.sess, send))
		_ = e.Send(echo, echoRequest, payload, 0)
		w.drain()
		icdPeer(w.bob, tc.sat)
		w.advance(tc.wait)
		if w.bob.sess.PeerActive(w.clk.Now()) != (tc.line == 1854) {
			t.Fatalf("line %d: peer active", tc.line)
		}
		recv.retain, send.retain = false, false
		w.dropNext = 1
		start := w.clk.Now()
		_ = recv.exchange.Send(echo, echoResponse, payload, 0)
		w.drain()
		d := w.until(tc.max, func() bool { return send.received == 1 })
		if send.received != 1 || d < tc.min || d > tc.max || w.alice.retx()+w.bob.retx() != 0 {
			t.Fatalf("line %d: delivered after %v (%v)", tc.line, d, w.clk.Now().Sub(start))
		}
		recv.exchange.Close()
	}
}

// TestReliableMessageProtocol.cpp:1948 CheckPeerRetxUsesIdleBackoffWhenNoMessagesReceived
func TestCHIPPeerRetxIdleWhenNoMessagesReceived(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{}
	w.register(recv)
	icdPeer(w.alice, 50*ms)
	w.advance(150 * ms)
	if w.alice.sess.PeerActive(w.clk.Now()) {
		t.Fatal("line 1987")
	}
	w.dropNext = 1
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	d := w.until(3*time.Second, func() bool { return w.alice.retx() == 0 })
	if w.alice.retx() != 0 || d < 1450*ms {
		t.Fatalf("line 2020: drained after %v", d)
	}
}

// TestReliableMessageProtocol.cpp:2025 CheckLostStandaloneAck
func TestCHIPLostStandaloneAck(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{retain: true}
	drop := true
	dropBobsAcks(w, &drop)
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	w.advance(StandaloneAckTimeout) // Bob's standalone ack goes out and is lost
	// CHIP takes the ack without sending it (sent 1); here it is sent and lost (sent 2).
	if w.net.Sent != 2 || w.net.Dropped != 1 || recv.received != 1 || send.received != 0 || w.alice.retx() != 1 {
		t.Fatalf("line 2085: sent %d", w.net.Sent)
	}
	if !recv.exchange.ack.standaloneSent {
		t.Fatal("line 2089: ack still pending")
	}
	drop = false
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if w.net.Sent != 3 || send.received != 1 || !send.piggybackAck || w.alice.retx() != 0 || w.bob.retx() != 1 {
		t.Fatalf("line 2113: sent %d", w.net.Sent)
	}
	if recv.exchange.ack.valid {
		t.Fatal("line 2117: receiver still has an ack entry")
	}
	recv.reset()
	send.reset()
	recv.retain = false
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 5 || recv.received != 1 || !recv.piggybackAck || w.alice.retx()+w.bob.retx() != 0 {
		t.Fatalf("line 2141: sent %d", w.net.Sent)
	}
	e.Close()
}

// TestReliableMessageProtocol.cpp:2157 CheckApplicationResponseDelayed (the MRP
// part): five transmissions, the last one delivered but its ack lost, so the
// sender gives up; the response still reaches the open exchange.
func TestCHIPApplicationResponseDelayed(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{retain: true}
	w.register(recv)
	send := &mockDelegate{} // closes, flushing its ack, when the response arrives
	w.alice.setPeer(100*ms, 100*ms)
	const maxTransmits = 5
	w.dropNext = maxTransmits - 1
	e := must(w.alice.m.NewExchange(w.alice.sess, send))
	_ = e.Send(echo, echoRequest, payload, 0)
	w.drain()
	if w.net.Sent != 1 || w.net.Dropped != 1 || w.alice.retx() != 1 || recv.received != 0 {
		t.Fatal("line 2208")
	}
	w.until(5*time.Second, func() bool { return w.net.Dropped >= maxTransmits-1 })
	if w.net.Sent != maxTransmits-1 || recv.received != 0 {
		t.Fatal("line 2221")
	}
	drop := true
	dropBobsAcks(w, &drop)
	w.until(5*time.Second, func() bool { return w.net.Sent >= maxTransmits })
	if w.net.Sent != maxTransmits || w.alice.retx() != 1 || recv.received != 1 || send.received != 0 {
		t.Fatal("line 2236")
	}
	w.advance(StandaloneAckTimeout) // Bob's standalone ack goes out and is lost
	drop = false
	// Now the response, with all but its last transmission lost (line 2252).
	w.net.Sent, w.net.Dropped = 0, 0
	w.bob.setPeer(100*ms, 100*ms)
	w.dropNext = maxTransmits - 1
	_ = recv.exchange.Send(echo, echoResponse, payload, 0)
	w.drain()
	if w.net.Sent != 1 || w.net.Dropped != 1 || w.alice.retx()+w.bob.retx() != 2 || send.received != 0 {
		t.Fatal("line 2262")
	}
	w.until(5*time.Second, func() bool { return w.alice.retx() == 0 })
	if send.deliveryFailed != 1 || send.received != 0 || w.bob.retx() != 1 {
		t.Fatalf("line 2290: failed %d", send.deliveryFailed)
	}
	w.until(5*time.Second, func() bool { return send.received == 1 })
	if w.net.Sent != maxTransmits+1 || w.net.Dropped != maxTransmits-1 || w.alice.retx()+w.bob.retx() != 0 || send.received != 1 {
		t.Fatalf("line 2304: sent %d dropped %d", w.net.Sent, w.net.Dropped)
	}
	recv.exchange.Close()
}

// TestExchangeMgr.cpp:113 CheckNewContextTest
func TestCHIPNewContext(t *testing.T) {
	w := newWorld(t, true)
	d := &mockDelegate{}
	e1 := must(w.alice.m.NewExchange(w.alice.sess, d))
	e2 := must(w.alice.m.NewExchange(w.alice.sess, d))
	if !e1.Initiator() || e1.Session() != w.alice.sess || e1.d != d || e2.ID() != e1.ID()+1 {
		t.Fatalf("ids %d %d", e1.ID(), e2.ID())
	}
	e1.Close()
	e2.Close()
}

// TestExchangeMgr.cpp:214 CheckUmhRegistrationTest: registration is per
// protocol (4.10.3.1); CHIP's per-message-type variant has no equivalent.
// TestExchangeMgr.cpp:242 CheckExchangeMessages: a message of an unregistered
// protocol is not delivered, one of a registered protocol is.
func TestCHIPExchangeMessages(t *testing.T) {
	w := newWorld(t, true)
	recv := &mockDelegate{}
	e := must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(message.ProtocolBDX, 2, make([]byte, 100), NoAckRequest)
	w.drain()
	if recv.received != 0 {
		t.Fatal("line 262")
	}
	w.bob.m.Register(message.ProtocolBDX, func(*Exchange) Delegate { return recv })
	e = must(w.alice.m.NewExchange(w.alice.sess, &mockDelegate{}))
	_ = e.Send(message.ProtocolBDX, 1, make([]byte, 100), NoAckRequest)
	w.drain()
	if recv.received != 1 {
		t.Fatal("line 272")
	}
	w.bob.m.Unregister(message.ProtocolBDX)
	if len(w.bob.m.accept) != 0 {
		t.Fatal("line 275")
	}
}

// TestExchange.cpp:161 CheckBasicMessageRoundTrip
func TestCHIPBasicMessageRoundTrip(t *testing.T) {
	w := newWorld(t, true)
	d2 := &mockDelegate{retain: true}
	w.register(d2)
	d1 := &mockDelegate{retain: true}
	e := must(w.alice.m.NewExchange(w.alice.sess, d1))
	_ = e.Send(echo, 1, nil, 0)
	w.drain()
	if d1.received != 0 || d2.received != 1 {
		t.Fatal("request")
	}
	_ = d2.exchange.Send(echo, 2, nil, 0)
	w.drain()
	if d1.received != 1 || d2.received != 1 {
		t.Fatal("response")
	}
	e.Close()
	d2.exchange.Close()
	w.advance(time.Second)
	if w.alice.retx()+w.bob.retx() != 0 || len(w.alice.m.exchanges)+len(w.bob.m.exchanges) != 0 {
		t.Fatal("exchanges left")
	}
}

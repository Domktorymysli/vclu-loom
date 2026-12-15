package session

// Rules of Matter Core Specification 1.6.1 (sections cited, no text).

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// paseOp builds an unsecured Secure Channel message the session layer lets through.
func paseHeader(op uint8, initiator bool) *message.ProtocolHeader {
	return &message.ProtocolHeader{Initiator: initiator, Opcode: op, Protocol: message.ProtocolSecureChannel}
}

// scRecorder takes unsolicited Secure Channel messages and keeps the exchange open.
type scRecorder struct {
	got []*exchange.Exchange
	ops []uint8
}

func (r *scRecorder) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, _ []byte) {
	r.got = append(r.got, e)
	r.ops = append(r.ops, h.Opcode)
}

func (r *scRecorder) OnDeliveryFailed(*exchange.Exchange, error) {}

func (n *node) acceptSecureChannel() *scRecorder {
	r := &scRecorder{}
	n.ex.Register(message.ProtocolSecureChannel, func(*exchange.Exchange) exchange.Delegate { return r })
	return r
}

// 4.13.2.1: the initiator picks a random Ephemeral Initiator Node ID from the
// Operational Node ID range (2.5.5, Table 4), distinct from its other contexts.
func TestSpecEphemeralNodeID(t *testing.T) {
	w := newWorld(t)
	seen := map[uint64]bool{}
	for i := 0; i < 8; i++ {
		u, err := w.alice.sm.NewUnsecured(w.bob.addr)
		if err != nil {
			t.Fatal(err)
		}
		id := u.EphemeralNodeID()
		if id < minOperationalNodeID || id > maxOperationalNodeID || seen[id] || !u.Initiator() {
			t.Fatalf("ephemeral ID %#x", id)
		}
		seen[id] = true
	}
	// Out-of-range draws are skipped: 0 and 0xFFFF_FFFF_FFFF_FFFF come first here.
	m := w.bob.sm
	m.cfg.Rand = &fixedThenSeq{make([]byte, 8), bytes.Repeat([]byte{0xff}, 8)}
	u, err := m.NewUnsecured(w.alice.addr)
	if err != nil {
		t.Fatal(err)
	}
	if id := u.EphemeralNodeID(); id < minOperationalNodeID || id > maxOperationalNodeID {
		t.Fatalf("ephemeral ID %#x", id)
	}
}

// fixedThenSeq returns its chunks in order, then a counting sequence.
type fixedThenSeq struct {
	a, b []byte
}

func (r *fixedThenSeq) Read(p []byte) (int, error) {
	for i := range p {
		switch {
		case len(r.a) > 0:
			p[i], r.a = r.a[0], r.a[1:]
		case len(r.b) > 0:
			p[i], r.b = r.b[0], r.b[1:]
		default:
			p[i] = byte(i + 1)
		}
	}
	return len(p), nil
}

// 4.14.1.2 message format: Session ID 0, unicast; the initiator sets S and no
// destination, the responder a Destination Node ID and no S; 4.13.2.1 matching.
func TestSpecUnsecuredFormatAndMatching(t *testing.T) {
	w := newWorld(t)
	rec := w.bob.acceptSecureChannel()
	u, _ := w.alice.sm.NewUnsecured(w.bob.addr)
	e, _ := w.alice.ex.NewExchange(u, &scRecorder{})
	var sent [][]byte
	w.net.Drop = func(p transport.Packet) bool { sent = append(sent, append([]byte(nil), p.Data...)); return false }
	if err := e.Send(message.ProtocolSecureChannel, 0x20, []byte{0x15, 0x18}, exchange.NoAckRequest); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	h, _, err := message.DecodeHeader(sent[0])
	if err != nil || h.SessionID != 0 || h.SessionType != message.UnicastSession || !h.HasSource || h.HasDestNode || h.Source != u.EphemeralNodeID() {
		t.Fatalf("initiator header %+v, %v", h, err)
	}
	if len(rec.got) != 1 {
		t.Fatalf("responder got %d, drops %v", len(rec.got), w.bob.drops)
	}
	resp := rec.got[0]
	ru := resp.Session().(*Unsecured)
	if ru.Initiator() || ru.EphemeralNodeID() != u.EphemeralNodeID() || ru.Peer() != w.alice.addr {
		t.Fatalf("responder context %+v", ru)
	}
	if err := resp.Send(message.ProtocolSecureChannel, 0x21, nil, exchange.NoAckRequest); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	h, _, _ = message.DecodeHeader(sent[1])
	if h.HasSource || !h.HasDestNode || h.DestNode != u.EphemeralNodeID() || h.SessionID != 0 {
		t.Fatalf("responder header %+v", h)
	}
	// A second message from the same initiator finds the same context.
	if err := e.Send(message.ProtocolSecureChannel, 0x22, nil, exchange.NoAckRequest); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	if len(w.bob.sm.unsecured) != 1 || len(rec.got) != 2 || rec.got[1] != resp {
		t.Fatalf("contexts %d, messages %d", len(w.bob.sm.unsecured), len(rec.got))
	}

	// Both or neither node ID: discarded (4.13.2.1 step 1.c).
	for _, h := range []message.Header{
		{MessageCounter: 9, Source: 1, HasSource: true, DestNode: 2, HasDestNode: true},
		{MessageCounter: 9},
	} {
		b, _ := h.Append(nil)
		b, _ = paseHeader(0x20, true).Append(b)
		w.bob.deliverFrom(w.alice.addr, b)
		wantDrop(t, w.bob, ErrNodeIDs)
	}
	// A destination nobody initiated with: unknown.
	h = message.Header{MessageCounter: 9, DestNode: 0x1234, HasDestNode: true}
	b, _ := h.Append(nil)
	b, _ = paseHeader(0x21, false).Append(b)
	w.alice.deliverFrom(w.bob.addr, b)
	wantDrop(t, w.alice, ErrUnknownSession)
}

// 4.6.7 step 1.c.ii with 4.6.5.4: the unencrypted reception state is created
// from the first message with the bitmap all ones; then 4.6.5.3.
func TestSpecUnencryptedReceptionInit(t *testing.T) {
	w := newWorld(t)
	rec := w.bob.acceptSecureChannel()
	send := func(counter uint32, op uint8) {
		h := message.Header{MessageCounter: counter, Source: 0x77, HasSource: true}
		b, _ := h.Append(nil)
		b, _ = (&message.ProtocolHeader{Initiator: true, Opcode: op, ExchangeID: uint16(counter), Protocol: message.ProtocolSecureChannel}).Append(b)
		w.bob.deliverFrom(w.alice.addr, b)
	}
	send(1000, 0x20) // new: creates the state
	send(1000, 0x20) // max: duplicate
	send(999, 0x20)  // inside the window, bit set by initialisation: duplicate
	send(1001, 0x20) // ahead: new
	send(10, 0x20)   // behind the window: new (a rebooted peer)
	if len(rec.ops) != 3 {
		t.Fatalf("delivered %d, want 3", len(rec.ops))
	}
}

// 4.13.2: only CASE, PASE, UDC and Secure Channel status reports (and the MRP
// ack) travel unencrypted; PASE and CASE never travel encrypted (4.14.1.2).
func TestSpecEncryptionRules(t *testing.T) {
	w := newWorld(t)
	rec := w.bob.acceptSecureChannel()
	for i, c := range []struct {
		proto message.ProtocolID
		op    uint8
		ok    bool
	}{
		{message.ProtocolSecureChannel, 0x20, true},
		{message.ProtocolSecureChannel, 0x24, true},
		{message.ProtocolSecureChannel, 0x30, true},
		{message.ProtocolSecureChannel, 0x33, true},
		{message.ProtocolSecureChannel, 0x40, true},
		{message.ProtocolSecureChannel, 0x10, true},
		{message.ProtocolSecureChannel, 0x00, false}, // MCSP
		{message.ProtocolSecureChannel, 0x50, false}, // ICD Check-In
		{message.ProtocolSecureChannel, 0x25, false},
		{message.ProtocolInteractionModel, 0x02, false},
		{message.ProtocolBDX, 0x01, false},
	} {
		h := message.Header{MessageCounter: uint32(100 + i), Source: 0x77, HasSource: true}
		b, _ := h.Append(nil)
		b, _ = (&message.ProtocolHeader{Initiator: true, Opcode: c.op, ExchangeID: uint16(i), Protocol: c.proto}).Append(b)
		n := len(w.bob.drops)
		w.bob.deliverFrom(w.alice.addr, b)
		if dropped := len(w.bob.drops) > n; dropped == c.ok {
			t.Errorf("%v op %#x: dropped %v", c.proto, c.op, dropped)
		} else if dropped {
			wantDrop(t, w.bob, ErrEncryptionRequired)
		}
	}
	a, _ := w.pasePair()
	for _, op := range []uint8{0x20, 0x22, 0x24, 0x30, 0x32, 0x33} {
		msg, _, _ := a.Seal(paseHeader(op, true), nil)
		w.deliver(w.alice, w.bob, msg)
		wantDrop(t, w.bob, ErrEstablishment)
	}
	msg, _, _ := a.Seal(paseHeader(0x40, true), make([]byte, 8))
	n := len(rec.ops)
	w.deliver(w.alice, w.bob, msg)
	if len(rec.ops) != n+1 {
		t.Fatalf("encrypted status report not delivered: %v", w.bob.drops)
	}
}

// 4.7.2 step 2.a.i: no keys for the Session ID; 4.13.3: a session still being
// established takes no messages; group messages are not supported yet.
func TestSpecSecureLookup(t *testing.T) {
	w := newWorld(t)
	a, b := w.pasePair()
	b.Close()
	w.deliver(w.alice, w.bob, seal(t, a, nil))
	wantDrop(t, w.bob, ErrUnknownSession)

	s, _ := w.bob.sm.Allocate(PASE)
	a.peerID = s.LocalSessionID()
	w.deliver(w.alice, w.bob, seal(t, a, nil))
	wantDrop(t, w.bob, ErrNotActive)

	g := message.Header{SessionID: 1, SessionType: message.GroupSession, MessageCounter: 1, Source: 1, HasSource: true, DestGroup: 1, HasDestGroup: true}
	buf, _ := g.Append(nil)
	w.bob.deliverFrom(w.alice.addr, append(buf, make([]byte, 22)...))
	wantDrop(t, w.bob, ErrGroupUnsupported)
	w.bob.deliverFrom(w.alice.addr, []byte{0x00, 0x01})
	wantDrop(t, w.bob, ErrMalformed)
}

// 4.14.1.2 (Session Encryption Keys): the initiator seals with I2R, the
// responder with R2I; 4.8.1.1 PASE nonce node 0, CASE the sender's node.
func TestSpecKeysAndNonce(t *testing.T) {
	w := newWorld(t)
	a, _ := w.pasePair()
	k, _ := DeriveKeys(testSecret, nil, false)
	i2r, _ := mcrypto.NewAEAD(k.I2R)
	msg := seal(t, a, []byte("x"))
	h, hl, _ := message.DecodeHeader(msg)
	if _, err := message.Open(nil, i2r, msg, &h, hl, 0); err != nil {
		t.Fatalf("PASE initiator message does not open with I2R, node 0: %v", err)
	}
	ca := inject(t, w.alice.sm, CASE, 7, 7, false, w.bob.addr, 0xA, 0xB)
	msg = seal(t, ca, []byte("x"))
	h, hl, _ = message.DecodeHeader(msg)
	r2i, _ := mcrypto.NewAEAD(k.R2I)
	if _, err := message.Open(nil, r2i, msg, &h, hl, 0xA); err != nil {
		t.Fatalf("CASE responder message does not open with R2I, local node: %v", err)
	}
}

// 4.14.1.2: after establishment the peer's synchronised max is 0, so counter 0
// is a duplicate and 1 is new; 4.6.1.1: the local counter starts in [1, 2^28].
func TestSpecCountersAtActivation(t *testing.T) {
	w := newWorld(t)
	a, b := w.pasePair()
	if b.recv.Max() != 0 {
		t.Fatalf("peer max %d", b.recv.Max())
	}
	if err := b.recv.CheckUnicast(0); !errors.Is(err, message.ErrDuplicate) {
		t.Fatal("counter 0 accepted")
	}
	if err := b.recv.CheckUnicast(1); err != nil {
		t.Fatal(err)
	}
	_, c, _ := a.Seal(echoHeader(), nil)
	if c < 2 || c > 1<<28+1 {
		t.Fatalf("first counter %d", c)
	}
}

// 4.13.3.1 item 15.d: PeerActiveMode = now - ActiveTimestamp < SESSION_ACTIVE_THRESHOLD;
// item 13/14: both timestamps start at creation; receiving moves ActiveTimestamp.
func TestSpecPeerActiveMode(t *testing.T) {
	w := newWorld(t)
	a, b := w.pasePair()
	th := b.PeerParams().ActiveThreshold
	if !b.PeerActive(w.clk.Now()) || b.PeerActive(w.clk.Now().Add(th)) {
		t.Fatal("PeerActiveMode at creation")
	}
	w.clk.Advance(10 * time.Second)
	if b.PeerActive(w.clk.Now()) {
		t.Fatal("active after the threshold")
	}
	w.deliver(w.alice, w.bob, seal(t, a, nil))
	if !b.PeerActive(w.clk.Now()) || !b.SessionTimestamp().Equal(w.clk.Now()) {
		t.Fatal("receive did not refresh the timestamps")
	}
}

// 4.11.1.1: a full table evicts the least recently used active session.
func TestSpecEvictionWhenFull(t *testing.T) {
	w := newWorld(t)
	m, _ := NewManager(Config{Clock: w.clk, Exchanges: w.alice.ex, Rand: &seqRand{}, MaxSecure: 2})
	s1, _ := m.Allocate(PASE)
	s2, _ := m.Allocate(PASE)
	if _, err := m.Allocate(PASE); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("all establishing: %v", err)
	}
	k, _ := DeriveKeys(testSecret, nil, false)
	_ = s1.Activate(Activation{PeerSessionID: 9, Keys: k, PeerParams: exchange.DefaultSessionParams()})
	s3, err := m.Allocate(CASE)
	if err != nil || m.Find(s1.LocalSessionID()) != nil || m.Find(s2.LocalSessionID()) != s2 || s1.Active() {
		t.Fatalf("eviction: %v", err)
	}
	if _, _, err := s1.Seal(echoHeader(), nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("evicted session seals: %v", err)
	}
	_ = s3
}

// Activate wipes the keys it was handed; Close drops the attestation challenge.
func TestActivateWipesKeys(t *testing.T) {
	w := newWorld(t)
	s, _ := w.alice.sm.Allocate(PASE)
	k, _ := DeriveKeys(testSecret, nil, false)
	want := append([]byte(nil), k.AttestationChallenge...)
	if err := s.Activate(Activation{PeerSessionID: 1, Keys: k, PeerParams: exchange.DefaultSessionParams()}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.I2R, make([]byte, 16)) || !bytes.Equal(k.R2I, make([]byte, 16)) {
		t.Fatal("keys not wiped")
	}
	if !bytes.Equal(s.AttestationChallenge(), want) {
		t.Fatal("challenge lost")
	}
	ch := s.challenge
	s.Close()
	if !bytes.Equal(ch, make([]byte, 16)) {
		t.Fatal("challenge not wiped")
	}
}

// Unsecured contexts are capped; the least recently active one without an open
// exchange or pin goes, and with none to evict the new message is dropped
// (review finding 1, CHIP's UnauthenticatedSessionTable).
func TestUnsecuredCap(t *testing.T) {
	w := newWorld(t)
	rec := w.bob.acceptSecureChannel() // keeps every exchange open
	send := func(src uint64) {
		h := message.Header{MessageCounter: 5, Source: src, HasSource: true}
		b, _ := h.Append(nil)
		b, _ = paseHeader(0x20, true).Append(b)
		w.bob.deliverFrom(w.alice.addr, b)
		w.clk.Advance(time.Millisecond)
	}
	for i := 0; i < DefaultMaxUnsecured; i++ {
		send(uint64(i + 1))
	}
	send(1000)
	wantDrop(t, w.bob, ErrTooManySessions)
	if w.bob.sm.findUnsecured(false, 1) == nil || len(rec.got) != DefaultMaxUnsecured {
		t.Fatal("a context with an open exchange was evicted")
	}
	// Closing the exchanges frees all but the pinned context 1.
	w.bob.sm.findUnsecured(false, 1).Retain()
	for _, e := range rec.got {
		e.Close()
	}
	for i := 0; i < DefaultMaxUnsecured+3; i++ {
		send(uint64(2000 + i))
		for _, e := range rec.got {
			e.Close()
		}
	}
	if n := len(w.bob.sm.unsecured); n != DefaultMaxUnsecured {
		t.Fatalf("%d contexts", n)
	}
	if w.bob.sm.findUnsecured(false, 1) == nil || w.bob.sm.findUnsecured(false, 2) != nil {
		t.Fatal("wrong context evicted")
	}
	w.bob.sm.findUnsecured(false, 1).Release()
	send(3000)
	if w.bob.sm.findUnsecured(false, 1) != nil {
		t.Fatal("released context not evicted")
	}
	// An initiator cannot open a context either when nothing can go.
	m := w.bob.sm
	for _, u := range m.unsecured {
		u.Retain()
	}
	if _, err := m.NewUnsecured(w.alice.addr); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("NewUnsecured on a full table: %v", err)
	}
}

// Review finding 5: an unsecured context's peer moves only on a new message;
// a duplicate from elsewhere leaves it.
func TestUnsecuredPeerOnlyOnNewMessage(t *testing.T) {
	w := newWorld(t)
	w.bob.acceptSecureChannel()
	h := message.Header{MessageCounter: 5, Source: 0x77, HasSource: true}
	b, _ := h.Append(nil)
	b, _ = paseHeader(0x20, true).Append(b)
	w.bob.deliverFrom(w.alice.addr, b)
	other := netip.MustParseAddrPort("[fe80::bad]:5540")
	w.bob.deliverFrom(other, b)
	u := w.bob.sm.findUnsecured(false, 0x77)
	if u.Peer() != w.alice.addr {
		t.Fatalf("peer moved to %v on a duplicate", u.Peer())
	}
	h.MessageCounter = 6
	b, _ = h.Append(nil)
	b, _ = paseHeader(0x22, true).Append(b)
	w.bob.deliverFrom(other, b)
	if u.Peer() != other {
		t.Fatalf("peer %v after a new message", u.Peer())
	}
}

// 4.14.2.7: a CASE session records the peer node, fabric and CATs; a PASE session none of them
// (4.13.3.1). The caller's CAT slice is copied.
func TestSpecCASEContext(t *testing.T) {
	w := newWorld(t)
	k, _ := DeriveKeys(testSecret, nil, false)
	cats := []uint32{0x00010001, 0xABCD0002}
	for _, kind := range []Kind{CASE, PASE} {
		s, err := w.alice.sm.Allocate(kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Activate(Activation{PeerSessionID: 9, Peer: w.bob.addr, Keys: k, PeerParams: exchange.DefaultSessionParams(),
			LocalNode: 0xA, PeerNode: 0xB, FabricIndex: 3, PeerCATs: cats}); err != nil {
			t.Fatal(err)
		}
		k, _ = DeriveKeys(testSecret, nil, false)
		got := s.PeerCATs()
		switch kind {
		case CASE:
			if s.LocalNode() != 0xA || s.PeerNode() != 0xB || s.FabricIndex() != 3 || len(got) != 2 || got[1] != cats[1] {
				t.Fatalf("CASE context %x %x %d %v", s.LocalNode(), s.PeerNode(), s.FabricIndex(), got)
			}
			cats[0] = 0
			if s.PeerCATs()[0] != 0x00010001 {
				t.Fatal("CATs not copied")
			}
		case PASE:
			if s.LocalNode() != 0 || s.PeerNode() != 0 || len(got) != 0 {
				t.Fatal("PASE session has node IDs or CATs")
			}
		}
	}
}

// 11.18.6.12: removing a fabric closes the sessions of that fabric and no other.
func TestSpecCloseFabric(t *testing.T) {
	w := newWorld(t)
	k, _ := DeriveKeys(testSecret, nil, false)
	var ss []*Secure
	for _, idx := range []uint8{1, 2, 1} {
		s, _ := w.alice.sm.Allocate(CASE)
		if err := s.Activate(Activation{PeerSessionID: 9, Peer: w.bob.addr, Keys: k, PeerParams: exchange.DefaultSessionParams(),
			LocalNode: 1, PeerNode: 2, FabricIndex: idx}); err != nil {
			t.Fatal(err)
		}
		k, _ = DeriveKeys(testSecret, nil, false)
		ss = append(ss, s)
	}
	var told []*Secure
	w.alice.sm.OnClose(func(s *Secure) { told = append(told, s) })
	if n := w.alice.sm.CloseFabric(1); n != 2 || ss[0].Active() || !ss[1].Active() || ss[2].Active() ||
		w.alice.sm.Find(ss[0].LocalSessionID()) != nil {
		t.Fatalf("closed %d", n)
	}
	// OnClose hears each closed session once (subscriptions end with their session).
	ss[0].Close()
	if len(told) != 2 || told[0] == ss[1] || told[1] == ss[1] {
		t.Fatalf("OnClose told %d", len(told))
	}
}

// 11.18.6.8 step 10.a: AddNOC over PASE gives the session its new fabric, once; 11.10.7.6 step 4
// and 11.10.7.2.2 step 2: every PASE session can be closed, CASE ones stay.
func TestSpecBindFabricAndClosePASE(t *testing.T) {
	w := newWorld(t)
	p, _ := w.pasePair()
	if p.BindFabric(0) == nil || p.BindFabric(3) != nil || p.FabricIndex() != 3 || p.BindFabric(4) == nil {
		t.Fatal("bind")
	}
	k, _ := DeriveKeys(testSecret, nil, false)
	c, _ := w.alice.sm.Allocate(CASE)
	if err := c.Activate(Activation{PeerSessionID: 9, Peer: w.bob.addr, Keys: k, PeerParams: exchange.DefaultSessionParams(),
		LocalNode: 1, PeerNode: 2, FabricIndex: 1}); err != nil {
		t.Fatal(err)
	}
	if c.BindFabric(2) == nil {
		t.Fatal("CASE session rebound")
	}
	if n := w.alice.sm.ClosePASE(); n != 1 || p.Active() || !c.Active() {
		t.Fatalf("closed %d", n)
	}
}

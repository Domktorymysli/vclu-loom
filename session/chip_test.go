package session

// Ports of connectedhomeip tests at 3e201930b3019c69194a6cc46f3505584dffdde0;
// each names its file and line. See CONFORMANCE.md.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/transport"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// src/crypto/tests/TestSessionKeystore.cpp:83-100 (vector), 176 (TestDeriveSessionKeys).
func TestCHIPDeriveSessionKeys(t *testing.T) {
	k, err := deriveKeys([]byte("secret"), []byte("salt123"), []byte("info123"))
	if err != nil {
		t.Fatal(err)
	}
	// The derived keys are listed in the vector's comment (lines 88-90).
	for _, c := range []struct {
		name string
		got  []byte
		want string
	}{
		{"I2R", k.I2R, "a134e284e8628486f4d620a711f3cb50"},
		{"R2I", k.R2I, "8a84a74c1550cf1dc57e5f8a099dcf37"},
		{"AttestationChallenge", k.AttestationChallenge, "739184dd1465856473706661f5116be5"},
	} {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s = %x, want %s", c.name, c.got, c.want)
		}
	}
	// And the vector's checks: AES-CTR of 00..0f under a zero nonce with each key.
	pt := unhex("000102030405060708090a0b0c0d0e0f")
	nonce := make([]byte, 13)
	for _, c := range []struct {
		key  []byte
		want string
	}{
		{k.I2R, "621b8d7a6fea7fca036421b43cbca9bb"},
		{k.R2I, "6590f8ab855502cf87c5d94575cddb01"},
	} {
		ct, err := mcrypto.PrivacyEncrypt(c.key, pt, nonce)
		if err != nil || hex.EncodeToString(ct) != c.want {
			t.Errorf("AES-CTR = %x, %v; want %s", ct, err, c.want)
		}
	}
	k.Wipe()
	if !bytes.Equal(k.I2R, make([]byte, 16)) || !bytes.Equal(k.AttestationChallenge, make([]byte, 16)) {
		t.Error("Wipe left key bytes")
	}
}

// The encryptKey of every PASE entry of theMessageTestVector
// (src/transport/tests/TestSessionManagerDispatch.cpp:122) is the I2R key of
// InjectPaseSessionWithTestKey's secret (SessionManager.cpp:710-713).
func TestCHIPTestKeyIsVectorKey(t *testing.T) {
	k, err := DeriveKeys(testSecret, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.I2R) != "5eded244e5532b3cdc23409dbad052d2" {
		t.Fatalf("I2R = %x", k.I2R)
	}
}

// src/transport/tests/TestSecureSession.cpp:39 SecureChannelInitTest, 71
// SecureChannelEncryptTest, 112 SecureChannelDecryptTest: keys from an ECDH
// secret with salt "Test Salt"; an uninitialised context cannot encrypt, an
// initialised one cannot be initialised again, and the responder decrypts
// what the initiator encrypted.
func TestCHIPSecureChannel(t *testing.T) {
	w := newWorld(t)
	k1, _ := mcrypto.GenerateKey()
	k2, _ := mcrypto.GenerateKey()
	secret, err := k1.ECDH(k2.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keys := func() Keys {
		k, err := DeriveKeys(secret, []byte("Test Salt"), false)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, _ := w.alice.sm.Allocate(CASE)
	b, _ := w.bob.sm.Allocate(CASE)
	if _, _, err := a.Seal(echoHeader(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Seal before Activate: %v", err)
	}
	act := Activation{Initiator: true, PeerSessionID: b.LocalSessionID(), Peer: w.bob.addr, Keys: keys(),
		PeerParams: exchange.DefaultSessionParams(), LocalNode: 1, PeerNode: 2}
	if err := a.Activate(act); err != nil {
		t.Fatal(err)
	}
	act.Keys = keys()
	if err := a.Activate(act); err == nil {
		t.Fatal("second Activate accepted")
	}
	if err := b.Activate(Activation{PeerSessionID: a.LocalSessionID(), Peer: w.alice.addr, Keys: keys(),
		PeerParams: exchange.DefaultSessionParams(), LocalNode: 2, PeerNode: 1}); err != nil {
		t.Fatal(err)
	}
	pt := unhex("867464e50bd40d90e117a32d4bd4e1e6")
	w.deliver(w.alice, w.bob, seal(t, a, pt))
	if len(w.bob.got) != 1 || !bytes.Equal(w.bob.got[0], pt) {
		t.Fatalf("bob got %x, drops %v", w.bob.got, w.bob.drops)
	}
}

// src/transport/tests/TestSessionManager.cpp:138 CheckSimpleInitTest.
func TestCHIPCheckSimpleInit(t *testing.T) {
	newWorld(t)
}

// src/transport/tests/TestSessionManager.cpp:152 CheckMessageOverPaseTest:
// a message over PASE arrives; the largest message that fits is sent and
// received; one byte more fails to send.
func TestCHIPCheckMessageOverPase(t *testing.T) {
	w := newWorld(t)
	a, _ := w.pasePair()
	if err := a.Transmit(seal(t, a, []byte("Hello!\x00"))); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	if len(w.bob.got) != 1 || string(w.bob.got[0]) != "Hello!\x00" {
		t.Fatalf("got %q, drops %v", w.bob.got, w.bob.drops)
	}
	// IPv6: 1232 bytes of UDP payload (4.4.4); header 8, protocol header 6, MIC 16.
	max := transport.MaxUDPPayload(w.bob.addr.Addr()) - 8 - 6 - mcrypto.AEADMICSize
	large := bytes.Repeat([]byte{'t'}, max)
	if err := a.Transmit(seal(t, a, large)); err != nil {
		t.Fatalf("max-size message: %v", err)
	}
	w.net.Flush()
	if len(w.bob.got) != 2 || !bytes.Equal(w.bob.got[1], large) {
		t.Fatalf("large message not received, drops %v", w.bob.drops)
	}
	if err := a.Transmit(seal(t, a, append(large, 't'))); !errors.Is(err, transport.ErrTooLarge) {
		t.Fatalf("oversized message: %v", err)
	}
}

// src/transport/tests/TestSessionManager.cpp:259 SendEncryptedPacketTest: a
// message is received, and received again after the receiver's counter is reset (SetCounter(1)).
func TestCHIPSendEncryptedPacket(t *testing.T) {
	w := newWorld(t)
	a, b := w.pasePair()
	msg := seal(t, a, []byte("Hello!\x00"))
	w.deliver(w.alice, w.bob, msg)
	b.recv = message.NewReception(1)
	w.deliver(w.alice, w.bob, msg)
	if len(w.bob.got) != 2 {
		t.Fatalf("got %d messages, drops %v", len(w.bob.got), w.bob.drops)
	}
}

// src/transport/tests/TestSessionManager.cpp:348 SendBadEncryptedPacketTest:
// a changed message counter fails the MIC, an unknown session ID is dropped,
// the original still arrives.
func TestCHIPSendBadEncryptedPacket(t *testing.T) {
	w := newWorld(t)
	a, b := w.pasePair()
	msg := seal(t, a, []byte("Hello!\x00"))
	w.deliver(w.alice, w.bob, msg)

	b.recv = message.NewReception(1)
	bad := append([]byte(nil), msg...)
	bad[4]++ // message counter, little-endian at offset 4
	w.deliver(w.alice, w.bob, bad)
	wantDrop(t, w.bob, ErrAuth)

	b.recv = message.NewReception(1)
	bad = append([]byte(nil), msg...)
	bad[1] = 3 // session ID 3
	w.deliver(w.alice, w.bob, bad)
	wantDrop(t, w.bob, ErrUnknownSession)

	b.recv = message.NewReception(1)
	w.deliver(w.alice, w.bob, msg)
	if len(w.bob.got) != 2 {
		t.Fatalf("got %d messages, want 2", len(w.bob.got))
	}
}

// src/transport/tests/TestSessionManager.cpp:475 SendPacketWithOldCounterTest
// and 578 SendPacketWithTooOldCounterTest: after a message 5 (then
// WindowSize+2) counters later, the original is a duplicate and not delivered.
func TestCHIPSendPacketWithOldCounter(t *testing.T) {
	for _, skip := range []int{5, message.WindowSize + 2} {
		w := newWorld(t)
		a, _ := w.pasePair()
		first := seal(t, a, []byte("Hello!\x00"))
		w.deliver(w.alice, w.bob, first)
		var later []byte
		for i := 0; i < skip; i++ {
			later = seal(t, a, []byte("Hello!\x00"))
		}
		w.deliver(w.alice, w.bob, later)
		w.deliver(w.alice, w.bob, first)
		if len(w.bob.got) != 2 {
			t.Fatalf("skip %d: got %d messages, want 2", skip, len(w.bob.got))
		}
	}
}

// src/transport/tests/TestSessionManager.cpp:697 SessionAllocationTest:
// consecutive IDs, skipping 0 at the wrap, from a random start, with or
// without freeing, and never an ID in use.
func TestCHIPSessionAllocation(t *testing.T) {
	w := newWorld(t)
	m := w.alice.sm
	s1, err := m.Allocate(PASE)
	if err != nil {
		t.Fatal(err)
	}
	prev := s1.LocalSessionID()
	step := func(s *Secure) {
		t.Helper()
		id := s.LocalSessionID()
		if consecutive := id-prev == 1 || id == 1 && prev == 0xFFFF; id == 0 || !consecutive {
			t.Fatalf("ID %d after %d", id, prev)
		}
		prev = id
	}
	for i := 0; i < 10; i++ {
		s, err := m.Allocate(PASE)
		if err != nil {
			t.Fatal(err)
		}
		step(s)
	}
	// A new manager starts elsewhere (seqRand gives the same start, so feed another).
	m2, _ := NewManager(Config{Clock: w.clk, Exchanges: w.alice.ex, Rand: &seqRand{n: 0x77}})
	s, _ := m2.Allocate(PASE)
	prev = s.LocalSessionID()
	if prev == s1.LocalSessionID() {
		t.Fatalf("both managers started at %d", prev)
	}
	s.Close()
	for i := 0; i < 0xFFFF+10; i++ {
		s, err := m2.Allocate(PASE)
		if err != nil {
			t.Fatal(err)
		}
		step(s)
		s.Close()
	}
	// Held sessions are never handed out again.
	held := map[uint16]bool{}
	for i := 0; i < DefaultMaxSecure-1; i++ {
		s, _ := m2.Allocate(PASE)
		held[s.LocalSessionID()] = true
		for j := 0; j < i*7; j++ { // pseudo-random offsets, like RandomSessionIdAllocatorOffset
			x, _ := m2.Allocate(PASE)
			x.Close()
		}
	}
	for j := 0; j < 0xFFFF; j++ {
		s, err := m2.Allocate(PASE)
		if err != nil {
			t.Fatal(err)
		}
		if held[s.LocalSessionID()] {
			t.Fatalf("ID %d allocated twice", s.LocalSessionID())
		}
		s.Close()
	}
}

// exhaustedCounter stands in for a Counter at 0xFFFFFFFE (message.Counter has no setter).
type exhaustedCounter struct{ left int }

func (c *exhaustedCounter) Next() (uint32, error) {
	if c.left == 0 {
		return 0, message.ErrCounterExhausted
	}
	c.left--
	return 0xFFFFFFFF, nil
}

// src/transport/tests/TestSessionManager.cpp:827 SessionCounterExhaustedTest:
// at kMessageCounterMax-1 one more message is prepared, the next fails.
func TestCHIPSessionCounterExhausted(t *testing.T) {
	w := newWorld(t)
	a, _ := w.pasePair()
	a.counter = &exhaustedCounter{left: 1}
	if _, _, err := a.Seal(echoHeader(), []byte("Hello!\x00")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Seal(echoHeader(), []byte("Hello!\x00")); !errors.Is(err, message.ErrCounterExhausted) {
		t.Fatalf("Seal = %v", err)
	}
}

// src/transport/tests/TestSecureSessionTable.cpp:455 ValidateSessionSorting,
// the two cases without an eviction hint (lines 405-422 and 425-446): the
// least recently used active session goes, an establishing one never.
func TestCHIPSessionEvictionOrder(t *testing.T) {
	for _, c := range []struct {
		ts      []int
		active  []bool
		evicted int
	}{
		{[]int{9, 3, 2, 7, 1, 2}, []bool{true, true, true, true, true, true}, 4},
		{[]int{9, 3, 3, 7, 1, 2}, []bool{true, true, true, true, false, true}, 5},
	} {
		w := newWorld(t)
		m, _ := NewManager(Config{Clock: w.clk, Exchanges: w.alice.ex, Rand: &seqRand{}, MaxSecure: len(c.ts)})
		var ss []*Secure
		for i := range c.ts {
			s, err := m.Allocate(PASE)
			if err != nil {
				t.Fatal(err)
			}
			if c.active[i] {
				k, _ := DeriveKeys(testSecret, nil, false)
				_ = s.Activate(Activation{PeerSessionID: 1, Keys: k, PeerParams: exchange.DefaultSessionParams()})
			}
			s.lastUse = epoch.Add(time.Duration(c.ts[i]) * time.Millisecond)
			ss = append(ss, s)
		}
		if _, err := m.Allocate(PASE); err != nil {
			t.Fatal(err)
		}
		for i, s := range ss {
			if gone := m.Find(s.LocalSessionID()) != s; gone != (i == c.evicted) {
				t.Errorf("%v: session %d evicted = %v", c.ts, i, gone)
			}
		}
	}
}

// src/transport/tests/TestSessionManagerDispatch.cpp:581 TestSessionManagerDispatch
// with the five PASE entries of theMessageTestVector (lines 105-238): a
// responder session 0x0bb8 with the test key receives the wire bytes.
func TestCHIPSessionManagerDispatchPASE(t *testing.T) {
	for _, c := range []struct {
		name    string
		line    int
		privacy string
		payload string
		want    int
		drop    error
	}{
		{"no payload", 106, "00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817db", "", 1, nil},
		{"short payload", 132, "00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4a7", "1122334455", 1, nil},
		{"no payload / wrong MIC", 161, "00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817dd", "", 0, ErrAuth},
		{"short payload / wrong MIC", 187, "00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4aa", "", 0, ErrAuth},
		{"short payload / drop when privacy enabled", 213, "00b80b80" + "87beef06" + "aa26a0f901efce9f9a67c8137917d15b81d15d3133083197" + "58ea3f", "", 0, ErrPrivacy},
	} {
		w := newWorld(t)
		inject(t, w.bob.sm, PASE, 0x0bb8, 0x0bb8, false, w.alice.addr, 0, 0)
		// The vector's protocol header: vendor 0, protocol 0x7d20, opcode 0x64.
		w.bob.ex.Register(message.ProtocolID{ID: 0x7d20}, func(*exchange.Exchange) exchange.Delegate { return (*recorder)(w.bob) })
		w.bob.deliverFrom(netip.MustParseAddrPort("[::1]:5540"), unhex(c.privacy))
		if len(w.bob.got) != c.want {
			t.Errorf("%s (line %d): %d messages, want %d; drops %v", c.name, c.line, len(w.bob.got), c.want, w.bob.drops)
			continue
		}
		if c.want == 1 && hex.EncodeToString(w.bob.got[0]) != c.payload {
			t.Errorf("%s: payload %x", c.name, w.bob.got[0])
		}
		if c.drop != nil {
			wantDrop(t, w.bob, c.drop)
		}
	}
}

// src/transport/tests/TestSessionManagerDispatch.cpp:839
// TestUndecryptableMessageDoesNotRebindPeerAddress, 913
// TestReplayedMessageDoesNotRebindPeerAddress, 946
// TestAcceptedMessageFromNewAddressRebindsPeerAddress.
func TestCHIPPeerAddressRebinding(t *testing.T) {
	established := netip.MustParseAddrPort("[fe80::1]:5540")
	other := netip.MustParseAddrPort("[fe80::2]:5540")

	t.Run("undecryptable", func(t *testing.T) {
		w := newWorld(t)
		a := inject(t, w.alice.sm, PASE, 0x1234, 0x1234, true, w.bob.addr, 0, 0)
		b := inject(t, w.bob.sm, PASE, 0x1234, 0x1234, false, established, 0, 0)
		msg := seal(t, a, []byte{0x11, 0x22, 0x33, 0x44})
		msg[len(msg)-1] ^= 0xff
		w.bob.deliverFrom(other, msg)
		if b.Peer() != established {
			t.Fatalf("peer moved to %v", b.Peer())
		}
	})
	t.Run("replayed", func(t *testing.T) {
		w := newWorld(t)
		a, b := w.pasePair()
		b.peer = established
		msg := seal(t, a, []byte{0x11, 0x22, 0x33, 0x44})
		w.bob.deliverFrom(established, msg)
		w.bob.deliverFrom(other, msg)
		if b.Peer() != established {
			t.Fatalf("peer moved to %v", b.Peer())
		}
	})
	t.Run("accepted", func(t *testing.T) {
		w := newWorld(t)
		a, b := w.pasePair()
		b.peer = established
		w.bob.deliverFrom(other, seal(t, a, []byte{0x11, 0x22, 0x33, 0x44}))
		if b.Peer() != other {
			t.Fatalf("peer %v, want %v", b.Peer(), other)
		}
	})
}

// src/messaging/tests/TestReliableMessageProtocol.cpp:619
// CheckUnencryptedMessageReceiveFailure: an application message over an
// unsecured session is dropped by the receiver and nothing is retransmitted.
func TestCHIPUnencryptedMessageReceiveFailure(t *testing.T) {
	w := newWorld(t)
	u, err := w.alice.sm.NewUnsecured(w.bob.addr)
	if err != nil {
		t.Fatal(err)
	}
	e, err := w.alice.ex.NewExchange(u, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Send(message.ProtocolForTesting, 1, []byte("Hello!\x00"), exchange.NoAckRequest); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	if w.net.Sent != 1 || len(w.bob.got) != 0 {
		t.Fatalf("sent %d, bob got %d", w.net.Sent, len(w.bob.got))
	}
	wantDrop(t, w.bob, ErrEncryptionRequired)
}

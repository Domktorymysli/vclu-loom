package message

// Tests of rules stated in the Matter Core Specification 1.6.1, chapter 4,
// beyond the connectedhomeip ports in chip_test.go. Each names its section.

import (
	"bytes"
	"errors"
	"testing"
)

// 4.4.1.1: versions 1-15 are reserved and dropped; DSIZ 3 is reserved.
// 4.4.1.3: session types 2 and 3 are reserved. Reserved bits are ignored on reception.
func TestSpecHeaderReserved(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  string
		err  error
	}{
		{"version 1", "1000000001000000", ErrVersion},
		{"version 15", "f000000001000000", ErrVersion},
		{"DSIZ 3", "0300000001000000ffffffffffffffff", ErrMalformed},
		{"session type 2", "0001000201000000", ErrMalformed},
		{"session type 3", "0001000301000000", ErrMalformed},
		{"group ID in a unicast session", "0201000001000000aaaa", ErrMalformed},
		{"MX length past the end", "0000002001000000ff00", ErrMalformed},
		{"MX length cut", "000000200100000001", ErrMalformed},
	} {
		if _, _, err := DecodeHeader(unhex(t, tc.msg)); !errors.Is(err, tc.err) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.err)
		}
	}
	// Reserved Message Flags bit 3 and Security Flags bits 2-4 are ignored.
	h, n := decode(t, unhex(t, "0801001c01000000"))
	if n != 8 || h.SessionID != 1 || h.SessionType != UnicastSession || h.Extensions != nil || h.Privacy || h.Control {
		t.Fatalf("reserved bits: %+v", h)
	}
	if b := encode(t, h); !bytes.Equal(b, unhex(t, "0001000001000000")) {
		t.Fatalf("reserved bits not cleared on encode: % x", b)
	}
	// An MX length of zero is accepted and kept (4.4.1.7 says senders keep MX clear).
	h, n = decode(t, unhex(t, "00000020010000000000"))
	if n != 10 || h.Extensions == nil || len(h.Extensions) != 0 {
		t.Fatalf("empty MX: %d %+v", n, h)
	}
}

// 4.4.3.1: reserved Exchange Flags bits are ignored; 4.4.3.5: no V flag means vendor 0.
func TestSpecProtocolHeader(t *testing.T) {
	p, n := decodeProtocol(t, unhex(t, "e51001000000"))
	if n != 6 || !p.Initiator || !p.Reliable || p.Ack || p.Opcode != OpStandaloneAck || p.Protocol != ProtocolSecureChannel || !p.IsStandaloneAck() {
		t.Fatalf("%+v", p)
	}
	// V flag with vendor 0 decodes to the standard vendor and re-encodes without V.
	p, _ = decodeProtocol(t, unhex(t, "1001010000000100"))
	if p.Protocol != ProtocolInteractionModel {
		t.Fatalf("%+v", p)
	}
	if b, _ := p.Append(nil); !bytes.Equal(b, unhex(t, "000101000100")) {
		t.Fatalf("% x", b)
	}
	// A flag needs the 4-byte Acknowledged Message Counter (4.4.3.6).
	if _, _, err := DecodeProtocolHeader(unhex(t, "020000000000010203")); err == nil {
		t.Fatal("short ack counter accepted")
	}
}

// 4.6.1.1: initial values are Crypto_DRBG(28) + 1, in [1, 2^28]; 4.6.6: the
// counter is incremented before use.
func TestSpecCounterInitialization(t *testing.T) {
	for _, tc := range []struct {
		rand  string
		value uint32
	}{
		{"00000000", 1},
		{"ffffffff", 1 << 28},
		{"ffffff0f", 1 << 28},
		{"00000010", 1},
		{"78563412", 0x02345678 + 1},
	} {
		c, err := NewGlobalCounter(bytes.NewReader(unhex(t, tc.rand)))
		if err != nil || c.Value() != tc.value {
			t.Fatalf("%s: %d, %v", tc.rand, c.Value(), err)
		}
		if v, _ := c.Next(); v != tc.value+1 {
			t.Fatalf("%s: first message counter %d", tc.rand, v)
		}
	}
	if _, err := NewSessionCounter(bytes.NewReader(nil)); err == nil {
		t.Fatal("empty random source accepted")
	}
	if c, err := NewSessionCounter(nil); err != nil || c.Value() < 1 || c.Value() > 1<<28 {
		t.Fatalf("crypto/rand: %d, %v", c.Value(), err)
	}
}

// Table 16: global counters roll over; secure session counters never wrap
// (4.6.2: the session ends first). See CONFORMANCE.md for the last value.
func TestSpecCounterRollover(t *testing.T) {
	g := &Counter{value: 0xFFFFFFFE, rollover: true}
	for _, want := range []uint32{0xFFFFFFFF, 0, 1} {
		if v, err := g.Next(); err != nil || v != want {
			t.Fatalf("global: %#x, %v", v, err)
		}
	}
	s := &Counter{value: 0xFFFFFFFE}
	if v, err := s.Next(); err != nil || v != 0xFFFFFFFF {
		t.Fatalf("session: %#x, %v", v, err)
	}
	for range 2 {
		if _, err := s.Next(); !errors.Is(err, ErrCounterExhausted) {
			t.Fatalf("session after 0xFFFFFFFF: %v", err)
		}
	}
}

// 4.6.5.4: a fresh state has the bitmap all 1, so only counters above max pass.
func TestSpecReceptionInitialization(t *testing.T) {
	r := NewReception(1000)
	for c := uint32(1000 - WindowSize); c <= 1000; c++ {
		if r.CheckUnicast(c) == nil || r.CheckGroup(c) == nil || r.CheckUnencrypted(c) == nil {
			t.Fatalf("%d accepted", c)
		}
	}
	if r.CheckUnicast(1001) != nil || r.CheckGroup(1001) != nil {
		t.Fatal("1001 refused")
	}
	// Trust-first (4.18.4 step 3.b.i.A) clears the bitmap instead.
	tf := TrustFirst(1000)
	if tf.CheckGroup(999) != nil || tf.CheckGroup(1000) == nil {
		t.Fatal("trust-first window")
	}
}

// 4.6.5.2.1: unicast counters above max are new, anything else outside the bitmap is a duplicate.
// 4.6.5.2.2: group counters in [max+1, max+2^31-1] are new, [max-2^31, max-33] duplicates.
func TestSpecReceptionEncrypted(t *testing.T) {
	var m uint32 = 0x80000010
	r := TrustFirst(m)
	for _, tc := range []struct {
		c              uint32
		unicast, group bool
	}{
		{m + 1, true, true},
		{0xFFFFFFFF, true, true},
		{m + 1<<31 - 1, false, true}, // wraps to 0x0000000F: below max for unicast
		{m + 1<<31, false, false},    // == max-2^31
		{m - WindowSize - 1, false, false},
		{m - WindowSize, true, true}, // inside the window, bit clear
		{m - 1, true, true},
		{m, false, false},
	} {
		if (r.CheckUnicast(tc.c) == nil) != tc.unicast || (r.CheckGroup(tc.c) == nil) != tc.group {
			t.Errorf("%#x: unicast %v group %v", tc.c, r.CheckUnicast(tc.c), r.CheckGroup(tc.c))
		}
	}
	r.CommitGroup(m - 5)
	if r.CheckGroup(m-5) == nil || r.CheckUnicast(m-5) == nil {
		t.Fatal("committed counter accepted again")
	}
}

// 4.6.5.3: unencrypted counters behind the window are new and roll the window
// back; near the bottom of the range the window covers the top of it.
func TestSpecReceptionUnencrypted(t *testing.T) {
	r := TrustFirst(1000)
	r.CommitUnencrypted(1000)
	if r.CheckUnencrypted(5) != nil {
		t.Fatal("counter behind the window refused")
	}
	r.CommitUnencrypted(5) // a rebooted peer
	if r.Max() != 5 || r.CheckUnencrypted(5) == nil {
		t.Fatalf("max %d", r.Max())
	}
	for _, c := range []uint32{0xFFFFFFF0, 0xFFFFFFFF, 0, 4} {
		if r.CheckUnencrypted(c) != nil {
			t.Fatalf("%#x refused", c)
		}
		r.CommitUnencrypted(c)
		if r.Max() != 5 || r.CheckUnencrypted(c) == nil {
			t.Fatalf("%#x not recorded in the window", c)
		}
	}
}

// 4.8.1.1, Table 17: Security Flags, Message Counter, Source Node ID, little-endian.
func TestSpecNonce(t *testing.T) {
	n := Nonce(0x81, 0x01020304, 0x1122334455667788)
	if !bytes.Equal(n[:], unhex(t, "81040302018877665544332211")) {
		t.Fatalf("% x", n)
	}
}

// 4.9.2: the example in the text (same numbers as TestCryptoContext.cpp).
func TestSpecPrivacyNonceExample(t *testing.T) {
	got := PrivacyNonce(42, unhex(t, "c5a0063ad5d2518191400dd68c5c163b"))
	if !bytes.Equal(got[:], unhex(t, "002ad2518191400dd68c5c163b")) {
		t.Fatalf("% x", got)
	}
}

// 4.9.3 step 3.d: only Message Counter, Source and Destination are obfuscated;
// flags, Session ID, Security Flags, the MX length and payload stay.
func TestSpecPrivacyRegion(t *testing.T) {
	pk := unhex(t, "bfe9da016a765365f2dd97a9f939e425")
	h := Header{SessionID: 7, SessionType: GroupSession, Privacy: true, MessageCounter: 9,
		Source: 1, HasSource: true, DestGroup: 2, HasDestGroup: true, Extensions: []byte{0xAA}}
	msg := encode(t, h)
	msg = append(msg, bytes.Repeat([]byte{0x55}, 6+16)...)
	orig := append([]byte(nil), msg...)
	if err := Obfuscate(pk, msg); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg[:4], orig[:4]) || bytes.Equal(msg[4:22], orig[4:22]) || !bytes.Equal(msg[22:], orig[22:]) {
		t.Fatalf("obfuscated % x\nfrom % x", msg, orig)
	}
	back, err := Deobfuscate(pk, msg)
	if err != nil || !bytes.Equal(back, orig) {
		t.Fatalf("% x, %v", back, err)
	}
	// Without the P flag nothing changes.
	h.Privacy = false
	plain := append(encode(t, h), make([]byte, 22)...)
	cp := append([]byte(nil), plain...)
	if err := Obfuscate(pk, plain); err != nil || !bytes.Equal(plain, cp) {
		t.Fatal("obfuscated without P flag")
	}
}

// 4.8.2, 4.8.3: the header is the AAD, so any header change fails the MIC;
// an unsecured header cannot be sealed.
func TestSpecSealOpen(t *testing.T) {
	a := testAEAD(t)
	h := Header{SessionID: 0x1234, MessageCounter: 77}
	msg, err := Seal(nil, a, &h, 0, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	rh, n := decode(t, msg)
	if pt, err := Open(nil, a, msg, &rh, n, 0); err != nil || string(pt) != "payload" {
		t.Fatalf("%q, %v", pt, err)
	}
	for i := range n {
		bad := append([]byte(nil), msg...)
		bad[i] ^= 1
		bh, bn, err := DecodeHeader(bad)
		if err != nil {
			continue
		}
		if _, err := Open(nil, a, bad, &bh, bn, 0); err == nil {
			t.Fatalf("header byte %d changed, MIC still verifies", i)
		}
	}
	if _, err := Open(nil, a, msg, &rh, n, 1); err == nil {
		t.Fatal("wrong nonce node verifies")
	}
	if _, err := Seal(nil, a, &Header{}, 0, nil); err == nil {
		t.Fatal("unsecured header sealed")
	}
	if _, err := Open(nil, a, msg[:n+15], &rh, n, 0); err == nil {
		t.Fatal("message shorter than the MIC opened")
	}
}

// 4.6.5.2: an encrypted counter behind the window is a duplicate, so committing
// one (a caller bug) must not move the window back; only 4.6.5.3 rolls back.
func TestSpecCommitBeforeWindow(t *testing.T) {
	for name, commit := range map[string]func(*Reception, uint32){
		"unicast": (*Reception).CommitUnicast, "group": (*Reception).CommitGroup,
	} {
		r := TrustFirst(1000)
		r.CommitUnicast(999)
		commit(&r, 10)
		if r.Max() != 1000 || r.CheckUnicast(999) == nil || r.CheckGroup(999) == nil {
			t.Fatalf("%s: max %d, window lost", name, r.Max())
		}
	}
	r := TrustFirst(1000)
	r.CommitUnencrypted(10)
	if r.Max() != 10 {
		t.Fatal("unencrypted: no rollback")
	}
}

// 4.8.1.1: a group message without a Source Node ID (S flag 0) is dropped;
// it cannot be sealed either.
func TestSpecGroupNeedsSource(t *testing.T) {
	a := testAEAD(t)
	h := Header{SessionID: 7, SessionType: GroupSession, MessageCounter: 1, DestGroup: 2, HasDestGroup: true}
	if _, err := Seal(nil, a, &h, 0, []byte("x")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("seal: %v", err)
	}
	h.Source, h.HasSource = 9, true
	msg, err := Seal(nil, a, &h, 9, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	// The same bytes with the S flag cleared and the source cut out, MIC unchanged.
	bad := append([]byte{msg[0] &^ 0x04}, msg[1:8]...)
	bad = append(bad, msg[16:]...)
	bh, n := decode(t, bad)
	if _, err := Open(nil, a, bad, &bh, n, 0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("open: %v", err)
	}
}

// 4.8.1.1: the CASE nonce carries the node that protects the message, so each
// side seals with its own node ID and opens with the peer's; the other choice fails.
func TestSpecNonceDirection(t *testing.T) {
	a := testAEAD(t)
	const alice, bob = 0x1111, 0x2222
	for _, dir := range []struct{ from, to uint64 }{{alice, bob}, {bob, alice}} {
		h := Header{SessionID: 0x4321, MessageCounter: 5}
		msg, err := Seal(nil, a, &h, dir.from, []byte("hi"))
		if err != nil {
			t.Fatal(err)
		}
		rh, n := decode(t, msg)
		if pt, err := Open(nil, a, msg, &rh, n, dir.from); err != nil || string(pt) != "hi" {
			t.Fatalf("%#x -> %#x: receiver with the sender's ID: %v", dir.from, dir.to, err)
		}
		if _, err := Open(nil, a, msg, &rh, n, dir.to); err == nil {
			t.Fatalf("%#x -> %#x: opened with the receiver's own ID", dir.from, dir.to)
		}
	}
}

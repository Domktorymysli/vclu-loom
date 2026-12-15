package message

// Ports of the connectedhomeip message layer tests at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0: src/transport/raw/tests/TestMessageHeader.cpp,
// src/transport/tests/TestPeerMessageCounter.cpp, TestGroupMessageCounter.cpp,
// TestCryptoContext.cpp and the message vectors of TestSessionManagerDispatch.cpp.
// CONFORMANCE.md lists every test.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encode(t *testing.T, h Header) []byte {
	t.Helper()
	b, err := h.Append(nil)
	if err != nil {
		t.Fatalf("encode %+v: %v", h, err)
	}
	return b
}

func decode(t *testing.T, b []byte) (Header, int) {
	t.Helper()
	h, n, err := DecodeHeader(b)
	if err != nil {
		t.Fatalf("decode % x: %v", b, err)
	}
	return h, n
}

// TestMessageHeader.cpp:39 TestPacketHeaderInitialState
func TestCHIPPacketHeaderInitialState(t *testing.T) {
	var h Header
	if h.Control || h.MessageCounter != 0 || h.SessionID != 0 || h.SessionType != UnicastSession ||
		!h.valid() || !h.Unsecured() || h.HasDestNode || h.HasDestGroup || h.HasSource {
		t.Fatalf("zero header %+v", h)
	}
}

// TestMessageHeader.cpp:54 TestPayloadHeaderInitialState (opcode and exchange ID;
// CHIP's NotSpecified protocol has no equivalent, the zero value is Secure Channel).
func TestCHIPPayloadHeaderInitialState(t *testing.T) {
	var p ProtocolHeader
	if p.Opcode != 0 || p.ExchangeID != 0 {
		t.Fatalf("zero protocol header %+v", p)
	}
}

// TestMessageHeader.cpp:65 TestMaxEncodedSizesMatchEncoder: 8+8+8 and 6+2+4 bytes.
func TestCHIPMaxEncodedSizesMatchEncoder(t *testing.T) {
	h := Header{Source: 1, HasSource: true, DestNode: 2, HasDestNode: true}
	if b := encode(t, h); h.Size() != 24 || len(b) != 24 {
		t.Fatalf("packet header size %d, encoded %d", h.Size(), len(b))
	}
	p := ProtocolHeader{Protocol: ProtocolID{Vendor: 0xFFF1, ID: 1}, Opcode: 2, Ack: true, AckCounter: 3}
	b, err := p.Append(nil)
	if err != nil || p.Size() != 12 || len(b) != 12 {
		t.Fatalf("payload header size %d, encoded %d, %v", p.Size(), len(b), err)
	}
}

// MessageHeader.h:305 IsValidGroupMsg and 311 IsValidMCSPMsg.
func isValidGroupMsg(h Header) bool {
	return h.SessionType == GroupSession && h.HasSource && h.HasDestGroup && !h.Control
}

func isValidMCSPMsg(h Header) bool {
	return h.SessionType == GroupSession && h.HasSource && h.HasDestNode && h.Control
}

// TestMessageHeader.cpp:85 TestPacketHeaderEncodeDecode
func TestCHIPPacketHeaderEncodeDecode(t *testing.T) {
	h := Header{MessageCounter: 123}
	b := encode(t, h)
	got, n := decode(t, b)
	if n != len(b) || got.MessageCounter != 123 || got.HasDestNode { // line 98
		t.Fatalf("line 98: %+v", got)
	}

	h.Source, h.HasSource = 55, true // line 103
	b = encode(t, h)
	got, n = decode(t, b)
	if n != len(b) || got.MessageCounter != 123 || got.HasDestNode || !got.HasSource || got.Source != 55 {
		t.Fatalf("line 109: %+v", got)
	}

	h.HasSource, h.DestNode, h.HasDestNode = false, 11, true // line 115
	b = encode(t, h)
	got, n = decode(t, b)
	if n != len(b) || got.MessageCounter != 123 || got.DestNode != 11 || !got.HasDestNode || got.HasSource {
		t.Fatalf("line 120: %+v", got)
	}

	h = Header{MessageCounter: 234, Source: 77, HasSource: true, DestNode: 88, HasDestNode: true} // line 126
	b = encode(t, h)
	got, n = decode(t, b)
	if n != len(b) || got.MessageCounter != 234 || got.DestNode != 88 || got.Source != 77 {
		t.Fatalf("line 131: %+v", got)
	}

	h.Control = true // line 137
	got, _ = decode(t, encode(t, h))
	if got.MessageCounter != 234 || got.DestNode != 88 || got.Source != 77 || !got.Control {
		t.Fatalf("line 142: %+v", got)
	}

	h.SessionID = 2 // line 148
	got, _ = decode(t, encode(t, h))
	if got.Unsecured() || got.SessionID != 2 || got.DestNode != 88 || got.Source != 77 {
		t.Fatalf("line 153: %+v", got)
	}

	// line 171: a Group ID next to a Node ID cannot be encoded.
	h.DestGroup, h.HasDestGroup = 45, true
	if _, err := h.Append(nil); err == nil {
		t.Fatal("line 172: both destinations encoded")
	}
	h.HasDestNode, h.SessionType, h.Privacy, h.Control = false, GroupSession, true, false // lines 174-177
	got, _ = decode(t, encode(t, h))
	if got.MessageCounter != 234 || !got.HasDestGroup || got.DestGroup != 45 || got.Source != 77 || got.Control ||
		!isValidGroupMsg(got) {
		t.Fatalf("line 182: %+v", got)
	}

	// line 190: MCSP, a Node ID destination in a group session.
	h.HasDestGroup, h.DestNode, h.HasDestNode, h.Privacy, h.Control = false, 42, true, true, true
	got, _ = decode(t, encode(t, h))
	if got.DestNode != 42 || got.HasDestGroup || !got.Privacy || !isValidMCSPMsg(got) {
		t.Fatalf("line 196: %+v", got)
	}
}

func decodeProtocol(t *testing.T, b []byte) (ProtocolHeader, int) {
	t.Helper()
	p, n, err := DecodeProtocolHeader(b)
	if err != nil {
		t.Fatalf("decode % x: %v", b, err)
	}
	return p, n
}

// TestMessageHeader.cpp:203 TestPayloadHeaderEncodeDecode
func TestCHIPPayloadHeaderEncodeDecode(t *testing.T) {
	p := ProtocolHeader{Protocol: ProtocolID{0, 1221}, Opcode: 112, ExchangeID: 2233, Initiator: true}
	b, err := p.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, n := decodeProtocol(t, b)
	if n != len(b) || got.Opcode != 112 || got.ExchangeID != 2233 || got.Protocol != (ProtocolID{0, 1221}) || !got.Initiator {
		t.Fatalf("line 217: %+v", got)
	}
	p.Initiator = false // line 224: a fresh SetMessageType without SetInitiator
	b, _ = p.Append(nil)
	got, n = decodeProtocol(t, b)
	if n != len(b) || got.ExchangeID != 2233 || got.Protocol != (ProtocolID{0, 1221}) || got.Initiator {
		t.Fatalf("line 230: %+v", got)
	}
}

// TestMessageHeader.cpp:243 TestPacketHeaderEncodeDecodeBounds (decode side;
// Append grows its buffer, so the short-buffer encode cases do not apply).
func TestCHIPPacketHeaderEncodeDecodeBounds(t *testing.T) {
	for _, tc := range []struct {
		line int
		h    Header
		size int
	}{
		{259, Header{}, 8},
		{276, Header{HasSource: true, Source: 1}, 16},
		{291, Header{HasSource: true, Source: 1, HasDestNode: true, DestNode: 1}, 24},
		{308, Header{HasSource: true, Source: 1, HasDestGroup: true, DestGroup: 25, SessionType: GroupSession}, 18},
	} {
		b := encode(t, tc.h)
		if len(b) != tc.size {
			t.Fatalf("line %d: encoded %d bytes, want %d", tc.line, len(b), tc.size)
		}
		for short := 0; short < len(b); short++ {
			if _, _, err := DecodeHeader(b[:short]); err == nil {
				t.Fatalf("line %d: decoded from %d bytes", tc.line, short)
			}
		}
		if _, n := decode(t, b); n != len(b) {
			t.Fatalf("line %d: decoded %d bytes", tc.line, n)
		}
	}
}

// TestMessageHeader.cpp:318 TestPayloadHeaderEncodeDecodeBounds (decode side).
func TestCHIPPayloadHeaderEncodeDecodeBounds(t *testing.T) {
	buf := make([]byte, 64)
	for short := 0; short < 6; short++ {
		if _, _, err := DecodeProtocolHeader(buf[:short]); err == nil {
			t.Fatalf("decoded from %d bytes", short)
		}
	}
}

// TestMessageHeader.cpp:358 theSpecComplianceTestVector
var specComplianceVectors = []struct {
	line          int
	encoded       string
	messageFlags  byte
	sessionID     uint16
	securityFlags byte
	counter       uint32
	secure        bool
	groupID       int
}{
	{359, "0088770044332211", 0x00, 0x7788, 0x00, 0x11223344, true, -1},
	{372, "02eeddc1403020105634", 0x02, 0xDDEE, 0xC1, 0x10203040, true, 0x3456},
	{385, "0000000040302010", 0x00, 0x0000, 0x00, 0x10203040, false, -1},
}

// TestMessageHeader.cpp:400 TestSpecComplianceEncode
func TestCHIPSpecComplianceEncode(t *testing.T) {
	for _, v := range specComplianceVectors {
		h := Header{
			SessionID: v.sessionID, MessageCounter: v.counter,
			SessionType: SessionType(v.securityFlags & 3), Privacy: v.securityFlags&0x80 != 0, Control: v.securityFlags&0x40 != 0,
		}
		if v.groupID >= 0 {
			h.DestGroup, h.HasDestGroup = uint16(v.groupID), true
		}
		if b := encode(t, h); !bytes.Equal(b, unhex(t, v.encoded)) {
			t.Fatalf("line %d: % x", v.line, b)
		}
	}
}

// TestMessageHeader.cpp:425 TestSpecComplianceDecode
func TestCHIPSpecComplianceDecode(t *testing.T) {
	for _, v := range specComplianceVectors {
		b := unhex(t, v.encoded)
		h, n := decode(t, b)
		if n != len(b) || h.messageFlags() != v.messageFlags || h.SecurityFlags() != v.securityFlags ||
			h.SessionID != v.sessionID || h.MessageCounter != v.counter || h.Unsecured() == v.secure {
			t.Fatalf("line %d: %+v", v.line, h)
		}
	}
}

// TestMessageHeader.cpp:450 theTestVectorMsgExtensions, run by TestMsgExtensionsDecode (537).
func TestCHIPMsgExtensionsDecode(t *testing.T) {
	for _, v := range []struct {
		line                int
		msg                 string
		payloadOff, appOff  int
		extensions, secured bool
	}{
		{451, "00000000cccccccc" + "01cceeee6666bbbb", 8, 6, false, false},
		{460, "00000020cccccccc0400e4e3e2e1" + "01cceeee6666bbbb", 14, 6, true, false},
		{468, "04000020cccccccc11111111111111110400e4e3e2e1" + "01cceeee6666bbbb", 22, 6, true, false},
		{476, "01000020ccccccccdddddddddddddddd0400e4e3e2e1" + "01cceeee6666bbbb", 22, 6, true, false},
		{484, "05000020cccccccc1111111111111111dddddddddddddddd0400e4e3e2e1" + "01cceeee6666bbbb", 30, 6, true, false},
		{493, "02000021ccccccccdddd0400e4e3e2e1" + "01cceeee6666bbbb", 16, 6, true, false},
		{501, "06000021cccccccc1111111111111111dddd0400e4e3e2e1" + "01cceeee6666bbbb", 24, 6, true, false},
		{510, "00000000cccccccc" + "08cceeee66660400e4e3e2e1bbbb", 8, 12, false, true},
		{518, "00000020cccccccc0400e4e3e2e1" + "08cceeee66660400e4e3e2e1bbbb", 14, 12, true, true},
		{526, "05000020cccccccc1111111111111111dddddddddddddddd0400e4e3e2e1" + "09cceeee66660400e4e3e2e1bbbb", 30, 12, true, true},
	} {
		b := unhex(t, v.msg)
		h, n := decode(t, b)
		if n != v.payloadOff || (h.Extensions != nil) != v.extensions {
			t.Fatalf("line %d: header %d bytes, %+v", v.line, n, h)
		}
		p, m := decodeProtocol(t, b[n:])
		if m != v.appOff || (p.SecuredExtensions != nil) != v.secured || !bytes.Equal(b[n+m:], []byte{0xbb, 0xbb}) {
			t.Fatalf("line %d: protocol header %d bytes, %+v", v.line, m, p)
		}
		// Re-encoding reproduces the message byte for byte.
		re := encode(t, h)
		if re, _ = p.Append(re); !bytes.Equal(append(re, 0xbb, 0xbb), b) {
			t.Fatalf("line %d: re-encoded % x", v.line, re)
		}
	}
}

// TestPeerMessageCounter.cpp:37 counterValuesArray
var counterValues = []uint32{0, 10, 0x7FFFFFFF, 0x80000000, 0x80000001, 0x80000002, 0xFFFFFFF0, 0xFFFFFFFF}

// peer mirrors CHIP's PeerMessageCounter: NotSynced until the first group or
// unencrypted counter, which is trusted with a cleared window (SetCounter).
type peer struct {
	r      Reception
	synced bool
}

func (p *peer) verifyOrTrustFirstGroup(c uint32) error {
	if !p.synced {
		p.r, p.synced = TrustFirst(c), true
		return nil
	}
	return p.r.CheckGroup(c)
}

func (p *peer) verifyUnencrypted(c uint32) error {
	if !p.synced {
		p.r, p.synced = TrustFirst(c), true
		return nil
	}
	return p.r.CheckUnencrypted(c)
}

const w = WindowSize

// TestPeerMessageCounter.cpp:39 GroupRollOverTest
func TestCHIPGroupRollOver(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1); k <= 2*w; k++ {
			var c peer
			if c.verifyOrTrustFirstGroup(n) != nil {
				t.Fatal("first")
			}
			c.r.CommitGroup(n)
			if err := c.verifyOrTrustFirstGroup(n + k); err != nil {
				t.Fatalf("n=%#x k=%d: n+k: %v", n, k, err)
			}
			c.r.CommitGroup(n + k)
			if !errors.Is(c.verifyOrTrustFirstGroup(n), ErrDuplicate) {
				t.Fatalf("n=%#x k=%d: n accepted", n, k)
			}
			for i := n - w; i != n+k-w; i++ {
				if c.verifyOrTrustFirstGroup(i) == nil {
					t.Fatalf("n=%#x k=%d: %#x accepted", n, k, i)
				}
			}
			err := c.verifyOrTrustFirstGroup(n + k - w)
			if (k != w) != (err == nil) {
				t.Fatalf("n=%#x k=%d: n+k-w: %v", n, k, err)
			}
		}
	}
}

// backTrack runs GroupBackTrackTest (line 79) and UnencryptedBackTrackTest (line 355).
func backTrack(t *testing.T, verify func(*peer, uint32) error, commit func(*Reception, uint32)) {
	for _, n := range counterValues {
		var c peer
		if verify(&c, n) != nil {
			t.Fatal("first")
		}
		commit(&c.r, n)
		for k := uint32(1); k*k < w; k++ {
			if err := verify(&c, n-k*k); err != nil {
				t.Fatalf("n=%#x: n-%d: %v", n, k*k, err)
			}
			commit(&c.r, n-k*k)
		}
		if err := verify(&c, n+3); err != nil {
			t.Fatalf("n=%#x: n+3: %v", n, err)
		}
		commit(&c.r, n+3)
		for k := uint32(1); k*k < w; k++ {
			if verify(&c, n-k*k) == nil {
				t.Fatalf("n=%#x: n-%d accepted twice", n, k*k)
			}
		}
		for k := n + 3 - w; k != n+3; k++ {
			switch n - k {
			case 0, 1, 4, 9, 16, 25:
				continue
			}
			if err := verify(&c, k); err != nil {
				t.Fatalf("n=%#x: %#x: %v", n, k, err)
			}
			commit(&c.r, k)
		}
	}
}

// TestPeerMessageCounter.cpp:79 GroupBackTrackTest
func TestCHIPGroupBackTrack(t *testing.T) {
	backTrack(t, (*peer).verifyOrTrustFirstGroup, (*Reception).CommitGroup)
}

// leapValues are the sample points of the BigLeap and LargeStep tests.
func leapValues(n, k uint32) []uint32 {
	return []uint32{n + k/32 - w, n + k/16 - w, n + k/8 - w, n + k/4 - w, n + k/3 - w, n + k/2 - w, n + k - w - 1}
}

// TestPeerMessageCounter.cpp:118 GroupBigLeapTest
func TestCHIPGroupBigLeap(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1<<31 - 5); k <= 1<<31-1; k++ {
			var c peer
			_ = c.verifyOrTrustFirstGroup(n)
			c.r.CommitGroup(n)
			if err := c.verifyOrTrustFirstGroup(n + k); err != nil {
				t.Fatalf("n=%#x k=%#x: n+k: %v", n, k, err)
			}
			c.r.CommitGroup(n + k)
			if c.verifyOrTrustFirstGroup(n) == nil {
				t.Fatalf("n=%#x k=%#x: n accepted", n, k)
			}
			if err := c.verifyOrTrustFirstGroup(n - w); err != nil {
				t.Fatalf("n=%#x k=%#x: n-w: %v", n, k, err)
			}
			for _, v := range leapValues(n, k) {
				if c.verifyOrTrustFirstGroup(v) == nil {
					t.Fatalf("n=%#x k=%#x: %#x accepted", n, k, v)
				}
			}
			if err := c.verifyOrTrustFirstGroup(n + k - w); err != nil {
				t.Fatalf("n=%#x k=%#x: n+k-w: %v", n, k, err)
			}
		}
	}
}

// TestPeerMessageCounter.cpp:163 GroupOutOfWindow
func TestCHIPGroupOutOfWindow(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1 << 31); k <= 1<<31+2; k++ {
			var c peer
			_ = c.verifyOrTrustFirstGroup(n)
			c.r.CommitGroup(n)
			if !errors.Is(c.verifyOrTrustFirstGroup(n+k), ErrDuplicate) {
				t.Fatalf("n=%#x k=%#x accepted", n, k)
			}
		}
	}
}

// unicastStart is the common start of the Unicast tests: the session's state
// starts at 0 (kInitialSyncValue; 4.14.1.2 sets the peer's max to 0), then n
// arrives or, when that is impossible, the state jumps to n with an empty window.
func unicastStart(n uint32) Reception {
	r := NewReception(0)
	if r.CheckUnicast(n) == nil {
		r.CommitUnicast(n)
	} else {
		r = TrustFirst(n)
	}
	return r
}

// TestPeerMessageCounter.cpp:180 UnicastSmallStepTest
func TestCHIPUnicastSmallStep(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1); k <= 2*w; k++ {
			r := unicastStart(n)
			if !errors.Is(r.CheckUnicast(n), ErrDuplicate) {
				t.Fatalf("n=%#x k=%d: n accepted", n, k)
			}
			if k > 0xFFFFFFFF-n {
				if !errors.Is(r.CheckUnicast(n+k), ErrDuplicate) {
					t.Fatalf("n=%#x k=%d: wrapped n+k accepted", n, k)
				}
				continue
			}
			if err := r.CheckUnicast(n + k); err != nil {
				t.Fatalf("n=%#x k=%d: n+k: %v", n, k, err)
			}
			r.CommitUnicast(n + k)
			if !errors.Is(r.CheckUnicast(n), ErrDuplicate) {
				t.Fatalf("n=%#x k=%d: n accepted after n+k", n, k)
			}
			var lo, hi uint32
			if n >= w {
				lo = n - w
			}
			if n+k >= w {
				hi = n + k - w
			}
			for i := lo; i < hi; i++ {
				if r.CheckUnicast(i) == nil {
					t.Fatalf("n=%#x k=%d: %#x accepted", n, k, i)
				}
			}
			if n+k >= w {
				err := r.CheckUnicast(n + k - w)
				if (k != w && n+k != w) != (err == nil) {
					t.Fatalf("n=%#x k=%d: n+k-w: %v", n, k, err)
				}
			}
		}
	}
}

// TestPeerMessageCounter.cpp:250 UnicastLargeStepTest
func TestCHIPUnicastLargeStep(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1<<31 - 5); k <= 1<<31-1; k++ {
			r := unicastStart(n)
			if k > 0xFFFFFFFF-n {
				if !errors.Is(r.CheckUnicast(n+k), ErrDuplicate) {
					t.Fatalf("n=%#x k=%#x: wrapped n+k accepted", n, k)
				}
				continue
			}
			if err := r.CheckUnicast(n + k); err != nil {
				t.Fatalf("n=%#x k=%#x: n+k: %v", n, k, err)
			}
			r.CommitUnicast(n + k)
			if r.CheckUnicast(n) == nil {
				t.Fatalf("n=%#x k=%#x: n accepted", n, k)
			}
			if n >= w && r.CheckUnicast(n-w) == nil {
				t.Fatalf("n=%#x k=%#x: n-w accepted", n, k)
			}
			for _, v := range leapValues(n, k) {
				if r.CheckUnicast(v) == nil {
					t.Fatalf("n=%#x k=%#x: %#x accepted", n, k, v)
				}
			}
			if err := r.CheckUnicast(n + k - w); err != nil {
				t.Fatalf("n=%#x k=%#x: n+k-w: %v", n, k, err)
			}
		}
	}
}

// TestPeerMessageCounter.cpp:315 UnencryptedRollOverTest
func TestCHIPUnencryptedRollOver(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1); k <= 2*w; k++ {
			var c peer
			_ = c.verifyUnencrypted(n)
			c.r.CommitUnencrypted(n)
			if err := c.verifyUnencrypted(n + k); err != nil {
				t.Fatalf("n=%#x k=%d: n+k: %v", n, k, err)
			}
			c.r.CommitUnencrypted(n + k)
			err := c.verifyUnencrypted(n)
			if (k <= w) != errors.Is(err, ErrDuplicate) {
				t.Fatalf("n=%#x k=%d: n: %v", n, k, err)
			}
			err = c.verifyUnencrypted(n + k - w)
			if (k != w) != (err == nil) {
				t.Fatalf("n=%#x k=%d: n+k-w: %v", n, k, err)
			}
		}
	}
}

// TestPeerMessageCounter.cpp:355 UnencryptedBackTrackTest
func TestCHIPUnencryptedBackTrack(t *testing.T) {
	backTrack(t, (*peer).verifyUnencrypted, (*Reception).CommitUnencrypted)
}

// TestPeerMessageCounter.cpp:396 UnencryptedBigLeapTest
func TestCHIPUnencryptedBigLeap(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1<<31 - 5); k <= 1<<31-1; k++ {
			var c peer
			_ = c.verifyUnencrypted(n)
			c.r.CommitUnencrypted(n)
			if err := c.verifyUnencrypted(n + k); err != nil {
				t.Fatal(err)
			}
			c.r.CommitUnencrypted(n + k)
			for _, v := range append([]uint32{n, n - w, n + k - w}, leapValues(n, k)...) {
				if err := c.verifyUnencrypted(v); err != nil {
					t.Fatalf("n=%#x k=%#x: %#x: %v", n, k, v, err)
				}
			}
		}
	}
}

// TestPeerMessageCounter.cpp:444 UnencryptedOutOfWindow
func TestCHIPUnencryptedOutOfWindow(t *testing.T) {
	for _, n := range counterValues {
		for k := uint32(1 << 31); k <= 1<<31+2; k++ {
			var c peer
			_ = c.verifyUnencrypted(n)
			c.r.CommitUnencrypted(n)
			if err := c.verifyUnencrypted(n + k); err != nil {
				t.Fatalf("n=%#x k=%#x: %v", n, k, err)
			}
		}
	}
}

// TestGroupMessageCounter.cpp:252 CounterCommitRolloverTest (the counter part;
// the peer table is the session layer's).
func TestCHIPGroupCounterCommitRollover(t *testing.T) {
	var c peer
	for _, v := range []uint32{0xFFFFFFFF, 0, 1} {
		if err := c.verifyOrTrustFirstGroup(v); err != nil {
			t.Fatalf("%#x: %v", v, err)
		}
		c.r.CommitGroup(v)
	}
}

// TestGroupMessageCounter.cpp:278 CounterTrustFirstTest (the counter part).
func TestCHIPGroupCounterTrustFirst(t *testing.T) {
	var c peer
	steps := []struct {
		v      uint32
		ok     bool
		commit bool
	}{
		{5656, true, true}, {5756, true, true}, {4756, false, false},
		{5757, true, true}, {5758, true, true}, {5756, false, false},
	}
	for _, s := range steps {
		if err := c.verifyOrTrustFirstGroup(s.v); (err == nil) != s.ok {
			t.Fatalf("%d: %v", s.v, err)
		}
		if s.commit {
			c.r.CommitGroup(s.v)
		}
	}
	// Roll over (line 307), a second peer.
	var d peer
	for _, v := range []uint32{0xFFFFFFFF - 6, 0xFFFFFFFF - 1} {
		_ = d.verifyOrTrustFirstGroup(v)
		d.r.CommitGroup(v)
	}
	for _, v := range []uint32{0xFFFFFFFF, 0, 1, 2, 3, 4, 5, 6, 7} {
		if err := d.verifyOrTrustFirstGroup(v); err != nil {
			t.Fatalf("%#x: %v", v, err)
		}
	}
}

// TestCryptoContext.cpp:39 thePrivacyNonceTestVector, run by TestBuildPrivacyNonce (51).
// The same numbers are the example of spec 4.9.2.
func TestCHIPBuildPrivacyNonce(t *testing.T) {
	got := PrivacyNonce(0x002a, unhex(t, "c5a0063ad5d2518191400dd68c5c163b"))
	if want := unhex(t, "002ad2518191400dd68c5c163b"); !bytes.Equal(got[:], want) {
		t.Fatalf("% x", got)
	}
}

// TestSessionManagerDispatch.cpp:96 theMessageTestVector, the message-layer part
// of TestSessionManagerDispatch (581): nonce, encryption, privacy, MIC check, replay.
var dispatchVectors = []struct {
	line                                            int
	name                                            string
	payload, plain, encrypted, privacy              string
	encryptKey, privacyKey, epochKey, nonce, pNonce string
	sessionID                                       uint16
	delivered                                       bool
}{
	{106, "secure pase message (no payload)", "", "00b80b00393000000564ee0e207d",
		"00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817db",
		"00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817db",
		"5eded244e5532b3cdc23409dbad052d2", "", "", "00393000000000000000000000", "", 0x0bb8, true},
	{132, "secure pase message (short payload)", "1122334455", "00b80b00393000000564ee0e207d1122334455",
		"00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4a7",
		"00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4a7",
		"5eded244e5532b3cdc23409dbad052d2", "", "", "00393000000000000000000000", "", 0x0bb8, true},
	{161, "secure pase message (no payload / wrong MIC)", "", "00b80b00393000000564ee0e207d",
		"00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817dd",
		"00b80b00393000005a989ae42e8d847f535c3007e6150cd65867f2b817dd",
		"5eded244e5532b3cdc23409dbad052d2", "", "", "00393000000000000000000000", "", 0x0bb8, false},
	{187, "secure pase message (short payload / wrong MIC)", "1122334455", "00b80b00393000000564ee0e207d1122334455",
		"00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4aa",
		"00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4aa",
		"5eded244e5532b3cdc23409dbad052d2", "", "", "00393000000000000000000000", "", 0x0bb8, false},
	{213, "secure pase message (short payload / drop when privacy enabled)", "1122334455", "00b80b80393000000564ee0e207d1122334455",
		"00b80b8039300000aa26a0f901efce9f9a67c8137917d15b81d15d313308319758ea3f",
		"00b80b8087beef06aa26a0f901efce9f9a67c8137917d15b81d15d313308319758ea3f",
		"5eded244e5532b3cdc23409dbad052d2", "", "", "80393000000000000000000000", "0bb881d15d313308319758ea3f", 0x0bb8, false},
	{244, "secure group message (no privacy)", "", "067ddb0178563412010000000000000002000164ee0e207d",
		"067ddb01785634120100000000000000020065c767bc6cda0106c9801323900e9b3ce6d4bb0327d6",
		"067ddb01785634120100000000000000020065c767bc6cda0106c9801323900e9b3ce6d4bb0327d6",
		"ca92d7a0942d1a511a0e26ad074f4c2f", "bfe9da016a765365f2dd97a9f939e425", "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		"01785634120100000000000000", "db7d23900e9b3ce6d4bb0327d6", 0xdb7d, true},
	{276, "secure group message (no privacy, drop replay)", "", "067ddb0178563412010000000000000002000164ee0e207d",
		"067ddb01785634120100000000000000020065c767bc6cda0106c9801323900e9b3ce6d4bb0327d6",
		"067ddb01785634120100000000000000020065c767bc6cda0106c9801323900e9b3ce6d4bb0327d6",
		"ca92d7a0942d1a511a0e26ad074f4c2f", "bfe9da016a765365f2dd97a9f939e425", "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		"01785634120100000000000000", "db7d23900e9b3ce6d4bb0327d6", 0xdb7d, false},
	{308, "private group message", "", "067ddb8179563412010000000000000002000164ee0e207d",
		"067ddb8179563412010000000000000002002b2f915a66c9596290ebe4408217b3c0c921a2fca4e1",
		"067ddb81d926afce24c8a0981bdd44f4e7302b2f915a66c9596290ebe4408217b3c0c921a2fca4e1",
		"ca92d7a0942d1a511a0e26ad074f4c2f", "bfe9da016a765365f2dd97a9f939e425", "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		"01795634120100000000000000", "db7d408217b3c0c921a2fca4e1", 0xdb7d, true},
	{343, "private group message (wrong MIC)", "", "067ddb8179563412010000000000000002000164ee0e207d",
		"067ddb8179563412010000000000000002002b2f915a66c9596290ebe4408217b3c0c921a2fca4ee",
		"067ddb81d926afce24c8a0981bdd44f4e7302b2f915a66c9596290ebe4408217b3c0c921a2fca4ee",
		"ca92d7a0942d1a511a0e26ad074f4c2f", "bfe9da016a765365f2dd97a9f939e425", "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		"01795634120100000000000000", "db7d408217b3c0c921a2fca4e1", 0xdb7d, false},
}

// kCompressedFabricIdBuffer1 (TestSessionManagerDispatch.cpp:557), also the example of spec 4.17.2.
const compressedFabricID = "87e1b004e235a130"

func TestCHIPSessionManagerDispatchVectors(t *testing.T) {
	groups := map[uint64]*Reception{} // per source node, trust-first (KeySet kTrustFirst, line 568)
	for _, v := range dispatchVectors {
		t.Run(v.name, func(t *testing.T) {
			key := unhex(t, v.encryptKey)
			if v.epochKey != "" {
				// Operational group key (spec 4.17.2) from the epoch key.
				gk, err := mcrypto.KDF(unhex(t, v.epochKey), unhex(t, compressedFabricID), []byte("GroupKey v1.0"), 16)
				if err != nil || !bytes.Equal(gk, key) {
					t.Fatalf("line %d: group key % x, %v", v.line, gk, err)
				}
			}
			pk, err := PrivacyKey(key)
			if err != nil || (v.privacyKey != "" && !bytes.Equal(pk, unhex(t, v.privacyKey))) {
				t.Fatalf("line %d: privacy key % x, %v", v.line, pk, err)
			}
			a, err := mcrypto.NewAEAD(key)
			if err != nil {
				t.Fatal(err)
			}
			plain, encrypted, private := unhex(t, v.plain), unhex(t, v.encrypted), unhex(t, v.privacy)
			h, n := decode(t, plain)
			nonceNode := uint64(0) // PASE: Unspecified Node ID (4.8.1.1)
			if h.SessionType == GroupSession {
				nonceNode = h.Source
			}
			// The nonce field is documentation the CHIP test never reads; at lines 308
			// and 343 it lacks the P flag that BuildNonce (SessionManager.cpp:266) and
			// spec 4.8.1.1 include, and the encrypted bytes below are made with the P flag.
			nonce := Nonce(h.SecurityFlags(), h.MessageCounter, nonceNode)
			if want := unhex(t, v.nonce); h.Privacy && h.SessionType == GroupSession {
				want[0] |= 0x80
				if !bytes.Equal(nonce[:], want) {
					t.Fatalf("line %d: nonce % x", v.line, nonce)
				}
			} else if !bytes.Equal(nonce[:], want) {
				t.Fatalf("line %d: nonce % x", v.line, nonce)
			}
			if v.pNonce != "" {
				pn := PrivacyNonce(h.SessionID, encrypted[len(encrypted)-16:])
				if v.delivered && !bytes.Equal(pn[:], unhex(t, v.pNonce)) {
					t.Fatalf("line %d: privacy nonce % x", v.line, pn)
				}
			}
			// Sender: Seal then Obfuscate gives the wire bytes (valid MICs only).
			if v.delivered || v.line == 213 || v.line == 276 {
				sealed, err := Seal(nil, a, &h, nonceNode, plain[n:])
				if err != nil || !bytes.Equal(sealed, encrypted) {
					t.Fatalf("line %d: sealed % x, %v", v.line, sealed, err)
				}
				obfKey := pk
				if v.line == 213 {
					// This vector was obfuscated with the Encryption Key itself, not the
					// Privacy Key of 4.9.1; CHIP drops it before privacy processing.
					obfKey = key
				}
				if err := Obfuscate(obfKey, sealed); err != nil || !bytes.Equal(sealed, private) {
					t.Fatalf("line %d: obfuscated % x, %v", v.line, sealed, err)
				}
			}
			if v.line == 213 {
				// With the 4.9.1 Privacy Key the counter comes out wrong and the MIC fails: dropped.
				clear, err := Deobfuscate(pk, private)
				if err != nil {
					t.Fatal(err)
				}
				rh, rn := decode(t, clear)
				if _, err := Open(nil, a, clear, &rh, rn, nonceNode); err == nil {
					t.Fatal("line 213: opened with the spec Privacy Key")
				}
				return
			}
			// Receiver: deobfuscate, decode, open, replay check.
			// A wrong MIC changes the privacy nonce, so only valid MICs deobfuscate to the encrypted bytes.
			clear, err := Deobfuscate(pk, private)
			if err != nil || ((v.delivered || v.line == 276) && !bytes.Equal(clear, encrypted)) {
				t.Fatalf("line %d: deobfuscated % x, %v", v.line, clear, err)
			}
			rh, rn := decode(t, clear)
			pt, err := Open(nil, a, clear, &rh, rn, nonceNode)
			delivered := err == nil
			if delivered && rh.SessionType == GroupSession {
				r := groups[rh.Source]
				if r == nil {
					tf := TrustFirst(rh.MessageCounter)
					groups[rh.Source], r = &tf, &tf
				} else if r.CheckGroup(rh.MessageCounter) != nil {
					delivered = false
				} else {
					r.CommitGroup(rh.MessageCounter)
				}
			}
			if delivered != v.delivered {
				t.Fatalf("line %d: delivered %v (%v), want %v", v.line, delivered, err, v.delivered)
			}
			if delivered {
				p, m := decodeProtocol(t, pt)
				if !bytes.Equal(pt[m:], unhex(t, v.payload)) || p.ExchangeID != 0x0eee || rh.SessionID != v.sessionID {
					t.Fatalf("line %d: payload % x, %+v", v.line, pt[m:], p)
				}
			}
		})
	}
}

// TestSessionManagerDispatch.cpp:384 (privacy header exceeds buffer length) and
// TestGroupIncomingPrivacyBoundsCheck (748, message cut to 1 byte): refused, no panic.
func TestCHIPPrivacyBounds(t *testing.T) {
	pk := unhex(t, "bfe9da016a765365f2dd97a9f939e425")
	for _, msg := range [][]byte{unhex(t, "067ddb81000000000000000000000000"), {0x06}} {
		if _, err := Deobfuscate(pk, msg); err == nil {
			t.Fatalf("% x deobfuscated", msg)
		}
	}
}

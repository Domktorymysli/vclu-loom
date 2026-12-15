package securechannel

// Rules of Matter Core Specification 1.6.1 (sections cited, no text) and the
// negative cases of the PASE state machines.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Appendix D.4: the three encoding examples.
func TestSpecStatusReportExamples(t *testing.T) {
	for _, c := range []struct {
		r    StatusReport
		want string
	}{
		{StatusReport{General: Failure, Protocol: message.ProtocolBDX, Code: 0x0052}, "0100020000005200"},
		{StatusReport{General: Success, Protocol: message.ProtocolID{Vendor: 0xFFF1, ID: 0xAABB}}, "0000bbaaf1ff0000"},
		{StatusReport{General: Failure, Protocol: message.ProtocolID{Vendor: 0xFFF1, ID: 0xAABB}, Code: 9921, Data: []byte{0x55, 0x66, 0xEE, 0xFF}}, "0100bbaaf1ffc1265566eeff"},
	} {
		if got := hex.EncodeToString(c.r.Append(nil)); got != c.want {
			t.Errorf("%+v encodes as %s, want %s", c.r, got, c.want)
		}
		back, err := DecodeStatusReport(unhex(c.want))
		if err != nil || back.General != c.r.General || back.Protocol != c.r.Protocol || back.Code != c.r.Code || !bytes.Equal(back.Data, c.r.Data) {
			t.Errorf("%s decodes as %+v, %v", c.want, back, err)
		}
	}
}

// 4.11.1.5: the 500 ms example is ProtocolData F4 01; Table 19 codes and their general codes.
func TestSpecBusyAndCodes(t *testing.T) {
	b := BusyReport(500 * time.Millisecond)
	if hex.EncodeToString(b.Append(nil)) != "080000000000"+"0400"+"f401" {
		t.Fatalf("busy %x", b.Append(nil))
	}
	for code, g := range map[uint16]GeneralCode{
		CodeSessionEstablishmentSuccess: Success, CodeNoSharedTrustRoots: Failure,
		CodeInvalidParameter: Failure, CodeCloseSession: Success,
	} {
		if r := secureChannelReport(code); r.General != g || r.Protocol != message.ProtocolSecureChannel {
			t.Errorf("code %d: %+v", code, r)
		}
	}
	if _, err := DecodeStatusReport(unhex("08000000000004" + "00" + "f4")); !errors.Is(err, ErrStatusReport) {
		t.Fatal("busy with one byte of data accepted")
	}
	if MessageTooLarge != 17 {
		t.Fatal("D.3.1 MESSAGE_TOO_LARGE")
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// 4.14.1.2: opcodes (Table 18), I flags per message, all reliable, all on the
// unsecured session with the initiator's S flag and the responder's
// destination; PakeFinished is StatusReport(SUCCESS, SECURE_CHANNEL, 0). Then
// the keys of "Session Encryption Keys" protect application data both ways.
func TestSpecPASEFlow(t *testing.T) {
	w := newWorld(t)
	ctrl, dev := handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	want := []struct {
		op        uint8
		initiator bool
		from      *node
	}{
		{OpPBKDFParamRequest, true, w.ctrl}, {OpPBKDFParamResponse, false, w.dev},
		{OpPake1, true, w.ctrl}, {OpPake2, false, w.dev}, {OpPake3, true, w.ctrl}, {OpStatusReport, false, w.dev},
	}
	var got []sniff
	for _, s := range w.sniffed {
		if !s.secure && !s.ph.IsStandaloneAck() {
			got = append(got, s)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d establishment messages", len(got))
	}
	for i, s := range got {
		wnt := want[i]
		if s.ph.Opcode != wnt.op || s.ph.Initiator != wnt.initiator || s.from != wnt.from.addr || !s.ph.Reliable ||
			s.ph.Protocol != message.ProtocolSecureChannel || s.h.SessionID != 0 || s.h.HasSource != wnt.initiator ||
			s.h.HasDestNode == wnt.initiator || s.ph.ExchangeID != got[0].ph.ExchangeID {
			t.Errorf("message %d: %+v %+v", i, s.h, s.ph)
		}
	}
	if r, _ := DecodeStatusReport(got[5].body); r.General != Success || r.Code != CodeSessionEstablishmentSuccess || r.Protocol != message.ProtocolSecureChannel {
		t.Errorf("PakeFinished %+v", r)
	}
	cs, ds := ctrl.est.Session, dev.est.Session
	if cs.PeerSessionID() != ds.LocalSessionID() || ds.PeerSessionID() != cs.LocalSessionID() || !cs.Initiator() || ds.Initiator() {
		t.Error("session identifiers or roles")
	}
	if !bytes.Equal(cs.AttestationChallenge(), ds.AttestationChallenge()) || len(cs.AttestationChallenge()) != 16 {
		t.Error("attestation challenges differ")
	}
	if cs.Kind() != ds.Kind() || cs.PeerNode() != 0 || cs.FabricIndex() != 0 {
		t.Error("PASE context fields (4.13.3.1)")
	}
}

// 4.14.1.2 PBKDFParamRequest step 4 / PBKDFParamResponse step 5: with
// hasPBKDFParameters the response carries no pbkdf_parameters.
func TestSpecHasPBKDFParameters(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := w.device(ResponderConfig{})
	_, ctrl, err := w.pair(InitiatorConfig{PBKDFParameters: dm.Some(PBKDFParameters{Iterations: testIterations, Salt: testSalt})})
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatalf("pairing: %v", ctrl.err)
	}
	for _, s := range w.sniffed {
		if s.ph.Opcode == OpPBKDFParamResponse {
			m, err := DecodePBKDFParamResponse(s.body)
			if err != nil || m.PBKDFParameters.Present() {
				t.Fatalf("response %+v, %v", m, err)
			}
		}
	}
}

// 4.14.1.2 PBKDFParamResponse step 1: a passcodeID other than 0 gets
// StatusReport(FAILURE, SECURE_CHANNEL, INVALID_PARAMETER) and nothing more.
func TestSpecPasscodeID(t *testing.T) {
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	b, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 1, PasscodeID: 1}).Encode()
	rec := w.rawInitiator(OpPBKDFParamRequest, b)
	w.run(time.Second)
	wantInvalidParameter(t, rec)
	if len(*fails) != 1 {
		t.Fatalf("failures %v", *fails)
	}
}

func wantInvalidParameter(t *testing.T, rec *rawRecorder) {
	t.Helper()
	if len(rec.ops) != 1 || rec.ops[0] != OpStatusReport {
		t.Fatalf("got %v", rec.ops)
	}
	r, _ := DecodeStatusReport(rec.payloads[0])
	if r.General != Failure || r.Protocol != message.ProtocolSecureChannel || r.Code != CodeInvalidParameter {
		t.Fatalf("report %+v", r)
	}
}

// 4.14.1.2 Pake3 step 3: with a wrong passcode cB does not verify; the
// commissioner sends INVALID_PARAMETER, the device counts a failed attempt.
func TestSpecWrongPasscode(t *testing.T) {
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	_, ctrl, _ := w.pair(InitiatorConfig{Passcode: 4321})
	w.run(time.Minute)
	wantErr(t, ctrl.err, ErrInvalidParameter)
	if r, ok := w.lastStatus(w.ctrl); !ok || r.Code != CodeInvalidParameter || r.General != Failure {
		t.Fatalf("commissioner report %+v", r)
	}
	var se *StatusError
	if len(*fails) != 1 || !errors.As((*fails)[0], &se) || se.Report.Code != CodeInvalidParameter {
		t.Fatalf("device failures %v", *fails)
	}
	for _, s := range w.sniffed {
		if s.ph.Opcode == OpPake3 {
			t.Fatal("Pake3 sent after cB failed")
		}
	}
}

// driveTo runs a hand-driven commissioner (right passcode) through Pake1 and
// returns it with Pake2 received, for the cA and replay cases.
func driveTo(t *testing.T, w *world) (*rawRecorder, []byte) {
	t.Helper()
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: bytes.Repeat([]byte{7}, 32), InitiatorSessionID: 9}).Encode()
	rec := w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	if len(rec.ops) != 1 || rec.ops[0] != OpPBKDFParamResponse {
		t.Fatalf("got %v", rec.ops)
	}
	w0, w1, _ := mcrypto.PAKEValues(testPasscode, testSalt, testIterations)
	p, err := mcrypto.NewProver(mcrypto.PAKEContext(reqB, rec.payloads[0]), w0, w1)
	if err != nil {
		t.Fatal(err)
	}
	pA, _ := p.PA()
	pake1, _ := (&Pake1{PA: pA}).Encode()
	rec.send(t, OpPake1, pake1)
	w.run(time.Second)
	if len(rec.ops) != 2 || rec.ops[1] != OpPake2 {
		t.Fatalf("got %v", rec.ops)
	}
	return rec, pake1
}

// 4.14.1.2 Pake3 reception step 1: a wrong cA gets INVALID_PARAMETER and fails the attempt.
func TestSpecWrongCA(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	rec, _ := driveTo(t, w)
	pake3, _ := (&Pake3{CA: make([]byte, 32)}).Encode()
	rec.send(t, OpPake3, pake3)
	w.run(time.Second)
	rec.ops, rec.payloads = rec.ops[2:], rec.payloads[2:]
	wantInvalidParameter(t, rec)
	if dev.n != 0 || len(*fails) != 1 || !errors.Is((*fails)[0], ErrInvalidParameter) {
		t.Fatalf("device %d, failures %v", dev.n, *fails)
	}
}

// Malformed TLV in each message the device parses: INVALID_PARAMETER and a failed attempt.
func TestPASEMalformed(t *testing.T) {
	for _, c := range []struct {
		name string
		op   uint8
		body []byte
	}{
		{"request not TLV", OpPBKDFParamRequest, []byte{0xff, 0x00}},
		{"request random short", OpPBKDFParamRequest, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 31))
			w.Uint(tlv.Context(2), 1)
			w.Uint(tlv.Context(3), 0)
			w.Bool(tlv.Context(4), false)
		})},
		{"request missing passcodeId", OpPBKDFParamRequest, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.Uint(tlv.Context(2), 1)
			w.Bool(tlv.Context(4), false)
		})},
		{"request session ID too wide", OpPBKDFParamRequest, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.Uint(tlv.Context(2), 0x10000)
			w.Uint(tlv.Context(3), 0)
			w.Bool(tlv.Context(4), false)
		})},
		{"request session ID 0", OpPBKDFParamRequest, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.Uint(tlv.Context(2), 0)
			w.Uint(tlv.Context(3), 0)
			w.Bool(tlv.Context(4), false)
		})},
	} {
		w := newWorld(t)
		_, _, fails := w.device(ResponderConfig{})
		rec := w.rawInitiator(c.op, c.body)
		w.run(time.Second)
		wantInvalidParameter(t, rec)
		if len(*fails) != 1 {
			t.Fatalf("%s: failures %v", c.name, *fails)
		}
	}
	// Pake1 with a 64-byte pA after a good request.
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 9}).Encode()
	rec := w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	bad, _ := (&Pake1{PA: make([]byte, 64)}).Encode()
	rec.send(t, OpPake1, bad)
	w.run(time.Second)
	rec.ops, rec.payloads = rec.ops[1:], rec.payloads[1:]
	wantInvalidParameter(t, rec)
	// A well-formed pA that is not a curve point fails in SPAKE2+ (counted, mcrypto finding #3).
	w = newWorld(t)
	_, _, fails2 := w.device(ResponderConfig{})
	rec = w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	notPoint, _ := (&Pake1{PA: append([]byte{4}, make([]byte, 64)...)}).Encode()
	rec.send(t, OpPake1, notPoint)
	w.run(time.Second)
	rec.ops, rec.payloads = rec.ops[1:], rec.payloads[1:]
	wantInvalidParameter(t, rec)
	if len(*fails) != 1 || len(*fails2) != 1 {
		t.Fatalf("failures %v %v", *fails, *fails2)
	}
}

func mustEncode(t *testing.T, f func(w *tlv.Writer)) []byte {
	t.Helper()
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	f(w)
	w.End()
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Replayed Pake1: the same datagram again is a duplicate (4.6.7) the session
// layer acknowledges and the attempt never sees; a fresh copy after Pake2 is
// out of order and fails the attempt (as CHIP, no status report).
func TestPASEReplayedPake1(t *testing.T) {
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	rec, pake1 := driveTo(t, w)
	var dgram []byte
	for _, s := range w.sniffed {
		if s.ph.Opcode == OpPake1 && s.from == w.ctrl.addr {
			dgram = s.raw
		}
	}
	w.dev.sm.Receive(transportPacket(w.ctrl.addr, w.dev.addr, dgram))
	w.run(time.Second)
	if len(*fails) != 0 || len(rec.ops) != 2 {
		t.Fatalf("duplicate Pake1: failures %v, ops %v", *fails, rec.ops)
	}
	rec.send(t, OpPake1, pake1)
	w.run(time.Second)
	if len(*fails) != 1 || !errors.Is((*fails)[0], ErrUnexpectedMessage) || len(rec.ops) != 2 {
		t.Fatalf("replayed Pake1: failures %v, ops %v", *fails, rec.ops)
	}
}

// A lost Pake2 is retransmitted by MRP; the commissioner's retransmitted
// Pake1 is a duplicate. The attempt still succeeds.
func TestPASELostPake2(t *testing.T) {
	w := newWorld(t)
	lost := false
	w.dropIf = func(s sniff) bool {
		if !lost && s.ph.Opcode == OpPake2 {
			lost = true
			return true
		}
		return false
	}
	handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	if !lost {
		t.Fatal("Pake2 not dropped")
	}
}

// Messages out of order: Pake3 before Pake1 fails the attempt without a
// report (CHIP ValidateReceivedMessage); a Pake1 that opens an exchange is not
// a PASE start and is not counted.
func TestPASEUnexpectedOrder(t *testing.T) {
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 9}).Encode()
	rec := w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	p3, _ := (&Pake3{CA: make([]byte, 32)}).Encode()
	rec.send(t, OpPake3, p3)
	w.run(time.Second)
	if len(*fails) != 1 || !errors.Is((*fails)[0], ErrUnexpectedMessage) || len(rec.ops) != 1 {
		t.Fatalf("failures %v, ops %v", *fails, rec.ops)
	}
	p1, _ := (&Pake1{PA: make([]byte, 65)}).Encode()
	rec2 := w.rawInitiator(OpPake1, p1)
	w.run(time.Second)
	if len(*fails) != 1 || len(rec2.ops) != 0 {
		t.Fatalf("stray Pake1: failures %v, ops %v", *fails, rec2.ops)
	}
	// The device still accepts a proper attempt.
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil {
		t.Fatal(ctrl.err)
	}
}

// 5.5.1 / CM100: after 20 failed attempts the device stops accepting PASE.
func TestSpecFailedAttemptLimit(t *testing.T) {
	w := newWorld(t)
	exhausted := 0
	r, _, fails := w.device(ResponderConfig{OnExhausted: func() { exhausted++ }})
	for i := 0; i < DefaultMaxFailures; i++ {
		_, ctrl, err := w.pair(InitiatorConfig{Passcode: 4321})
		if err != nil {
			t.Fatal(err)
		}
		w.run(time.Minute)
		if ctrl.err == nil {
			t.Fatal("wrong passcode accepted")
		}
	}
	if len(*fails) != DefaultMaxFailures || exhausted != 1 || r.Failures() != DefaultMaxFailures {
		t.Fatalf("failures %d, exhausted %d", len(*fails), exhausted)
	}
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.run(time.Minute)
	wantErr(t, ctrl.err, ErrTimeout)
	if exhausted != 1 {
		t.Fatal("exhausted twice")
	}
}

// 4.11.1.5: a second commissioner during an attempt gets BUSY with the R flag
// clear, the request's Exchange ID and the time the current attempt may take.
func TestSpecBusy(t *testing.T) {
	w := newWorld(t)
	_, _, fails := w.device(ResponderConfig{})
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 9}).Encode()
	w.rawInitiator(OpPBKDFParamRequest, reqB) // stalls after PBKDFParamResponse
	w.run(time.Second)
	w.clk.Advance(10 * time.Second)
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.net.Flush()
	var se *StatusError
	if !errors.As(ctrl.err, &se) || !se.Report.IsBusy() {
		t.Fatalf("second commissioner: %v", ctrl.err)
	}
	if d, ok := se.Report.MinimumWait(); !ok || d <= 0 || d > DefaultResponderTimeout-10*time.Second+time.Second {
		t.Fatalf("wait %v", d)
	}
	var req, busy sniff
	for _, s := range w.sniffed {
		switch s.ph.Opcode {
		case OpPBKDFParamRequest:
			req = s
		case OpStatusReport:
			busy = s
		}
	}
	if busy.ph.Reliable || busy.ph.ExchangeID != req.ph.ExchangeID {
		t.Fatalf("busy header %+v, request %+v", busy.ph, req.ph)
	}
	if len(*fails) != 0 {
		t.Fatalf("busy counted as failure: %v", *fails)
	}
}

// Timeouts: the device gives an attempt DefaultResponderTimeout (and counts
// it), then accepts the next; the commissioner waits DefaultInitiatorTimeout per step.
func TestPASETimeouts(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 9}).Encode()
	w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	w.clk.Advance(DefaultResponderTimeout - 2*time.Second)
	if len(*fails) != 0 {
		t.Fatal("timed out early")
	}
	w.clk.Advance(2 * time.Second)
	if len(*fails) != 1 || !errors.Is((*fails)[0], ErrTimeout) {
		t.Fatalf("failures %v", *fails)
	}
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatalf("next attempt: %v", ctrl.err)
	}

	w = newWorld(t) // no device: only the ephemeral ack comes back
	start := w.clk.Now()
	_, ctrl, _ = w.pair(InitiatorConfig{})
	w.run(time.Hour)
	wantErr(t, ctrl.err, ErrTimeout)
	if d := w.clk.Now().Sub(start); d < DefaultInitiatorTimeout {
		t.Fatalf("gave up after %v", d)
	}
}

// fakeDevice answers PBKDFParamRequest with a crafted response.
func (w *world) fakeDevice(resp func(req PBKDFParamRequest) PBKDFParamResponse) {
	w.dev.ex.Register(message.ProtocolSecureChannel, func(*exchange.Exchange) exchange.Delegate {
		return &fakeDev{resp: resp}
	})
}

type fakeDev struct {
	resp func(PBKDFParamRequest) PBKDFParamResponse
}

func (f *fakeDev) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if h.Opcode != OpPBKDFParamRequest {
		return
	}
	req, _ := DecodePBKDFParamRequest(p)
	m := f.resp(req)
	b, _ := m.Encode()
	_ = e.Send(message.ProtocolSecureChannel, OpPBKDFParamResponse, b, 0)
}

func (f *fakeDev) OnDeliveryFailed(*exchange.Exchange, error) {}

// 3.9 and 5.5 CM99: the commissioner checks the iteration bounds and salt
// length; 4.14.1.2: the echoed initiatorRandom must match. Each failure sends
// INVALID_PARAMETER.
func TestSpecInitiatorChecksResponse(t *testing.T) {
	good := func(req PBKDFParamRequest) PBKDFParamResponse {
		return PBKDFParamResponse{InitiatorRandom: req.InitiatorRandom, ResponderRandom: make([]byte, 32), ResponderSessionID: 5,
			PBKDFParameters: dm.Some(PBKDFParameters{Iterations: 1000, Salt: testSalt})}
	}
	for _, c := range []struct {
		name string
		edit func(*PBKDFParamResponse)
	}{
		{"999 iterations", func(m *PBKDFParamResponse) {
			m.PBKDFParameters = dm.Some(PBKDFParameters{Iterations: 999, Salt: testSalt})
		}},
		{"100001 iterations", func(m *PBKDFParamResponse) {
			m.PBKDFParameters = dm.Some(PBKDFParameters{Iterations: 100001, Salt: testSalt})
		}},
		{"no parameters", func(m *PBKDFParamResponse) { m.PBKDFParameters = dm.Optional[PBKDFParameters]{} }},
		{"other random", func(m *PBKDFParamResponse) { m.InitiatorRandom = make([]byte, 32) }},
		{"session ID 0", func(m *PBKDFParamResponse) { m.ResponderSessionID = 0 }},
	} {
		w := newWorld(t)
		w.fakeDevice(func(req PBKDFParamRequest) PBKDFParamResponse {
			m := good(req)
			c.edit(&m)
			return m
		})
		_, ctrl, _ := w.pair(InitiatorConfig{})
		w.run(time.Minute)
		if ctrl.n != 1 || !errors.Is(ctrl.err, ErrInvalidParameter) {
			t.Errorf("%s: %v", c.name, ctrl.err)
			continue
		}
		if r, ok := w.lastStatus(w.ctrl); !ok || r.Code != CodeInvalidParameter {
			t.Errorf("%s: report %+v", c.name, r)
		}
	}
	// The good response goes on to Pake1.
	w := newWorld(t)
	w.fakeDevice(good)
	if _, _, err := w.pair(InitiatorConfig{}); err != nil {
		t.Fatal(err)
	}
	w.run(time.Second)
	if ops := w.ops(w.ctrl); len(ops) != 2 || ops[1] != OpPake1 {
		t.Fatalf("ops %v", ops)
	}
}

// 4.14.1.2: the commissioner may not use the session before PakeFinished; a
// lost PakeFinished is retransmitted and only then is the session active.
func TestSpecNoDataBeforePakeFinished(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := w.device(ResponderConfig{})
	lost := false
	w.dropIf = func(s sniff) bool {
		if !lost && s.ph.Opcode == OpStatusReport {
			lost = true
			return true
		}
		return false
	}
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.net.Flush()
	if !lost || dev.n != 1 || ctrl.n != 0 {
		t.Fatalf("lost %v, device %d, commissioner %d", lost, dev.n, ctrl.n)
	}
	w.run(time.Minute)
	if ctrl.n != 1 || ctrl.err != nil {
		t.Fatalf("after retransmission: %v", ctrl.err)
	}
	w.exchangeBothWays(ctrl.est.Session, dev.est.Session)
}

// After success the device stops listening (CHIP CommissioningWindowManager
// OnSessionEstablished); a new PBKDFParamRequest only gets its ack.
func TestPASEStopsAfterSuccess(t *testing.T) {
	w := newWorld(t)
	handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.run(time.Hour)
	wantErr(t, ctrl.err, ErrTimeout)
}

// Decoders: 4.14.1.2 field lengths (random 32, pA/pB 65, cA/cB 32, salt 16..32),
// mandatory fields, [tag-order], unknown context tags ignored, one anonymous
// structure and nothing after it.
func TestSpecDecoders(t *testing.T) {
	req := PBKDFParamRequest{InitiatorRandom: bytes.Repeat([]byte{1}, 32), InitiatorSessionID: 0x1234,
		HasPBKDFParameters: true, SessionParams: dm.Some(DefaultSessionParameters())}
	b, _ := req.Encode()
	got, err := DecodePBKDFParamRequest(b)
	if err != nil || got.InitiatorSessionID != 0x1234 || !got.HasPBKDFParameters || got.SessionParams != req.SessionParams {
		t.Fatalf("round trip %+v, %v", got, err)
	}
	resp := PBKDFParamResponse{InitiatorRandom: make([]byte, 32), ResponderRandom: make([]byte, 32), ResponderSessionID: 7,
		PBKDFParameters: dm.Some(PBKDFParameters{Iterations: 1000, Salt: testSalt})}
	b, _ = resp.Encode()
	if got, err := DecodePBKDFParamResponse(b); err != nil || got.ResponderSessionID != 7 || got.PBKDFParameters.Or(PBKDFParameters{}).Iterations != 1000 {
		t.Fatalf("response round trip %+v, %v", got, err)
	}
	for _, c := range []struct {
		name string
		ok   bool
		b    []byte
		dec  func([]byte) error
	}{
		{"pake1 ok", true, mustEncode(t, func(w *tlv.Writer) { w.OctetString(tlv.Context(1), make([]byte, 65)) }), dec1},
		{"pake1 unknown tag ignored", true, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 65))
			w.Uint(tlv.Context(9), 1)
			w.StartStruct(tlv.Context(10))
			w.End()
		}), dec1},
		{"pake1 profile tag ignored", true, mustEncode(t, func(w *tlv.Writer) {
			w.Uint(tlv.FullyQualified(0xFFF1, 0xDEED, 1), 1)
			w.OctetString(tlv.Context(1), make([]byte, 65))
		}), dec1},
		{"pake1 66 bytes", false, mustEncode(t, func(w *tlv.Writer) { w.OctetString(tlv.Context(1), make([]byte, 66)) }), dec1},
		{"pake1 as UTF-8 string", false, mustEncode(t, func(w *tlv.Writer) { w.String(tlv.Context(1), string(bytes.Repeat([]byte{'a'}, 65))) }), dec1},
		{"pake1 missing", false, mustEncode(t, func(*tlv.Writer) {}), dec1},
		{"pake1 trailing data", false, append(mustEncode(t, func(w *tlv.Writer) { w.OctetString(tlv.Context(1), make([]byte, 65)) }), 0x18), dec1},
		{"pake1 tagged outer", false, func() []byte {
			// The same structure with context tag 1 (control octet 0x35, tag 0x01).
			b := mustEncode(t, func(w *tlv.Writer) { w.OctetString(tlv.Context(1), make([]byte, 65)) })
			return append([]byte{0x35, 0x01}, b[1:]...)
		}(), dec1},
		{"pake1 array", false, func() []byte {
			w := tlv.NewWriter()
			w.StartArray(tlv.Anonymous())
			w.End()
			b, _ := w.Bytes()
			return b
		}(), dec1},
		{"pake2 ok", true, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 65))
			w.OctetString(tlv.Context(2), make([]byte, 32))
		}), dec2},
		{"pake2 out of order", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(2), make([]byte, 32))
			w.OctetString(tlv.Context(1), make([]byte, 65))
		}), dec2},
		{"pake2 duplicate", false, func() []byte {
			// Our writer refuses a repeated tag, so splice pB in twice (1+1+1+65 bytes each).
			b := mustEncode(t, func(w *tlv.Writer) {
				w.OctetString(tlv.Context(1), make([]byte, 65))
				w.OctetString(tlv.Context(2), make([]byte, 32))
			})
			return append(append(append([]byte{}, b[:69]...), b[1:69]...), b[69:]...)
		}(), dec2},
		{"pake2 cB 31", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 65))
			w.OctetString(tlv.Context(2), make([]byte, 31))
		}), dec2},
		{"pake3 ok", true, mustEncode(t, func(w *tlv.Writer) { w.OctetString(tlv.Context(1), make([]byte, 32)) }), dec3},
		{"pake3 empty", false, nil, dec3},
		{"response salt 15", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.OctetString(tlv.Context(2), make([]byte, 32))
			w.Uint(tlv.Context(3), 1)
			w.StartStruct(tlv.Context(4))
			w.Uint(tlv.Context(1), 1000)
			w.OctetString(tlv.Context(2), make([]byte, 15))
			w.End()
		}), decResp},
		{"response salt 33", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.OctetString(tlv.Context(2), make([]byte, 32))
			w.Uint(tlv.Context(3), 1)
			w.StartStruct(tlv.Context(4))
			w.Uint(tlv.Context(1), 1000)
			w.OctetString(tlv.Context(2), make([]byte, 33))
			w.End()
		}), decResp},
		{"response iterations missing", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.OctetString(tlv.Context(2), make([]byte, 32))
			w.Uint(tlv.Context(3), 1)
			w.StartStruct(tlv.Context(4))
			w.OctetString(tlv.Context(2), make([]byte, 16))
			w.End()
		}), decResp},
		{"response signed session ID", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.OctetString(tlv.Context(2), make([]byte, 32))
			w.Int(tlv.Context(3), 1)
		}), decResp},
		{"params threshold 17 bits", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.Uint(tlv.Context(2), 1)
			w.Uint(tlv.Context(3), 0)
			w.Bool(tlv.Context(4), false)
			w.StartStruct(tlv.Context(5))
			w.Uint(tlv.Context(3), 0x10000)
			w.End()
		}), decReq},
		{"request hasPBKDFParameters not bool", false, mustEncode(t, func(w *tlv.Writer) {
			w.OctetString(tlv.Context(1), make([]byte, 32))
			w.Uint(tlv.Context(2), 1)
			w.Uint(tlv.Context(3), 0)
			w.Uint(tlv.Context(4), 1)
		}), decReq},
	} {
		if err := c.dec(c.b); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func dec1(b []byte) error    { _, err := DecodePake1(b); return err }
func dec2(b []byte) error    { _, err := DecodePake2(b); return err }
func dec3(b []byte) error    { _, err := DecodePake3(b); return err }
func decReq(b []byte) error  { _, err := DecodePBKDFParamRequest(b); return err }
func decResp(b []byte) error { _, err := DecodePBKDFParamResponse(b); return err }

// 4.13.1: an encoder that writes any tag after 2 writes SESSION_ACTIVE_INTERVAL too.
func TestSpecSessionParametersActiveIntervalPresent(t *testing.T) {
	b, err := EncodeSessionParameters(SessionParameters{DataModelRevision: dm.Some[uint16](18)})
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeSessionParameters(b)
	if err != nil || p.ActiveInterval.Or(0) != 300 || p.IdleInterval.Present() || p.DataModelRevision.Or(0) != 18 {
		t.Fatalf("%+v, %v", p, err)
	}
	if b, _ := EncodeSessionParameters(SessionParameters{}); !bytes.Equal(b, []byte{0x15, 0x18}) {
		t.Fatalf("empty %x", b)
	}
}

// Review finding 3: an abandoned attempt drops its SPAKE2+ state (wiped by
// mcrypto Wipe, TestPASEWipeMidway) on both sides.
func TestPASEWipesOnAbort(t *testing.T) {
	w := newWorld(t)
	r, _, _ := w.device(ResponderConfig{})
	driveTo(t, w) // the device holds a verifier past Respond
	a := r.attempt
	if a == nil || a.verifier == nil {
		t.Fatal("no attempt in progress")
	}
	w.clk.Advance(DefaultResponderTimeout)
	if r.attempt != nil || a.verifier != nil {
		t.Fatal("device kept the verifier after the timeout")
	}

	w = newWorld(t)
	w.device(ResponderConfig{})
	w.dropIf = func(s sniff) bool { return s.ph.Opcode == OpPake2 } // the commissioner stalls after Pake1
	i, _, err := w.pair(InitiatorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	if i.prover == nil {
		t.Fatal("no prover after Pake1")
	}
	i.Cancel()
	if i.prover != nil {
		t.Fatal("commissioner kept the prover after Cancel")
	}
}

// Review finding 1: forged unsecured messages from fresh source IDs fill the
// device's table during an attempt; the attempt's context is kept and the
// commissioner finishes (CHIP evicts only unreferenced unsecured sessions).
func TestPASESurvivesForgedFlood(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	reqB, _ := (&PBKDFParamRequest{InitiatorRandom: bytes.Repeat([]byte{7}, 32), InitiatorSessionID: 9}).Encode()
	rec := w.rawInitiator(OpPBKDFParamRequest, reqB)
	w.run(time.Second)
	if len(rec.ops) != 1 {
		t.Fatalf("got %v", rec.ops)
	}
	forger := netip.MustParseAddrPort("[fe80::bad]:5540")
	for i := 0; i < 3*session.DefaultMaxUnsecured; i++ {
		h := message.Header{MessageCounter: 100, Source: uint64(0x1000 + i), HasSource: true}
		b, _ := h.Append(nil)
		b, _ = (&message.ProtocolHeader{Initiator: true, Reliable: true, Opcode: OpPake1, ExchangeID: uint16(i), Protocol: message.ProtocolSecureChannel}).Append(b)
		w.dev.sm.Receive(transportPacket(forger, w.dev.addr, b))
		w.clk.Advance(time.Millisecond)
	}
	w.net.Flush()
	w0, w1, _ := mcrypto.PAKEValues(testPasscode, testSalt, testIterations)
	p, _ := mcrypto.NewProver(mcrypto.PAKEContext(reqB, rec.payloads[0]), w0, w1)
	pA, _ := p.PA()
	pake1, _ := (&Pake1{PA: pA}).Encode()
	rec.send(t, OpPake1, pake1)
	w.run(time.Second)
	if len(rec.ops) != 2 || rec.ops[1] != OpPake2 {
		t.Fatalf("after the flood: got %v, device failures %v", rec.ops, *fails)
	}
	m2, _ := DecodePake2(rec.payloads[1])
	cA, _, err := p.Finish(m2.PB, m2.CB)
	if err != nil {
		t.Fatal(err)
	}
	pake3, _ := (&Pake3{CA: cA}).Encode()
	rec.send(t, OpPake3, pake3)
	w.run(time.Second)
	if dev.n != 1 || len(*fails) != 0 {
		t.Fatalf("established %d, failures %v", dev.n, *fails)
	}
}

// Review finding 2: 4.3.4 caps SII and SAI at one hour; larger intervals from
// a peer are clamped before MRP uses them.
func TestSpecRetryIntervalsClamped(t *testing.T) {
	p := SessionParameters{IdleInterval: dm.Some[uint32](0xFFFFFFFF), ActiveInterval: dm.Some[uint32](MaxRetryInterval + 1)}
	m := p.MRP()
	if m.IdleInterval != time.Hour || m.ActiveInterval != time.Hour {
		t.Fatalf("%+v", m)
	}
	p = SessionParameters{IdleInterval: dm.Some[uint32](MaxRetryInterval)}
	if p.MRP().IdleInterval != time.Hour {
		t.Fatal("one hour itself changed")
	}
}

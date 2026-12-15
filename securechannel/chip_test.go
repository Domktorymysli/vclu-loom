package securechannel

// Ports of connectedhomeip tests at 3e201930b3019c69194a6cc46f3505584dffdde0;
// each names its file and line. See CONFORMANCE.md.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// src/protocols/secure_channel/tests/TestStatusReport.cpp:44 NoData.
func TestCHIPStatusReportNoData(t *testing.T) {
	in := StatusReport{General: Success, Protocol: message.ProtocolSecureChannel, Code: CodeSessionEstablishmentSuccess}
	out, err := DecodeStatusReport(in.Append(nil))
	if err != nil || out.General != in.General || out.Protocol != in.Protocol || out.Code != in.Code || out.Data != nil {
		t.Fatalf("%+v, %v", out, err)
	}
}

// TestStatusReport.cpp:69 WithData: FAILURE, SECURE_CHANNEL, InvalidFabricConfig (3), six data bytes.
func TestCHIPStatusReportWithData(t *testing.T) {
	data := []byte{42, 19, 3, 1, 3, 0}
	in := StatusReport{General: Failure, Protocol: message.ProtocolSecureChannel, Code: 3, Data: data}
	out, err := DecodeStatusReport(in.Append(nil))
	if err != nil || out.General != Failure || out.Protocol != in.Protocol || out.Code != 3 || !bytes.Equal(out.Data, data) {
		t.Fatalf("%+v, %v", out, err)
	}
}

// TestStatusReport.cpp:99 TestBadStatusReport: an empty buffer and no buffer fail.
func TestCHIPBadStatusReport(t *testing.T) {
	for _, b := range [][]byte{make([]byte, 0, 10), nil, make([]byte, StatusReportSize-1)} {
		if _, err := DecodeStatusReport(b); !errors.Is(err, ErrStatusReport) {
			t.Errorf("%x: %v", b, err)
		}
	}
}

// TestStatusReport.cpp:112 TestMakeBusyStatusReport: 5000 ms.
func TestCHIPMakeBusyStatusReport(t *testing.T) {
	r := BusyReport(5000 * time.Millisecond)
	out, err := DecodeStatusReport(r.Append(nil))
	if err != nil || out.General != Busy || out.Protocol != message.ProtocolSecureChannel || out.Code != CodeBusy || !out.IsBusy() {
		t.Fatalf("%+v, %v", out, err)
	}
	if w, ok := out.MinimumWait(); !ok || w != 5000*time.Millisecond {
		t.Fatalf("wait %v, %v", w, ok)
	}
}

// encodeInStruct is the CHIP tests' writer: an anonymous structure holding
// the session parameters under context tag 1 (TestPairingSession.cpp:83-89).
func encodeInStruct(t *testing.T, p SessionParameters) []byte {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	p.write(w, tlv.Context(1))
	w.End()
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// decodeInStruct reads the parameters at tag 1 of an anonymous structure.
func decodeInStruct(b []byte) (p SessionParameters, found bool, err error) {
	err = decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		if tag != 1 {
			return errSkip
		}
		found = true
		p, err = readSessionParameters(r)
		return err
	})
	return p, found, err
}

// src/protocols/secure_channel/tests/TestPairingSession.cpp:75
// PairingSessionEncodeDecodeMRPParams and 104 PairingSessionEncodeDecodeTCPParams.
func TestCHIPPairingSessionEncodeDecodeParams(t *testing.T) {
	mrp := SessionParameters{IdleInterval: dm.Some[uint32](100), ActiveInterval: dm.Some[uint32](200), ActiveThreshold: dm.Some[uint16](4000)}
	got, _, err := decodeInStruct(encodeInStruct(t, mrp))
	if err != nil || got.MRP() != mrp.MRP() || got.MRP().IdleInterval != 100*time.Millisecond {
		t.Fatalf("MRP: %+v, %v", got.MRP(), err)
	}
	tcp := mrp
	tcp.SupportedTransports = dm.Some[uint16](0x02 | 0x04) // kTcpClient | kTcpServer (SessionParameters.h:71-72)
	tcp.MaxTCPMessageSize = dm.Some[uint32](50000)
	got, _, err = decodeInStruct(encodeInStruct(t, tcp))
	if err != nil || got != tcp {
		t.Fatalf("TCP: %+v, %v", got, err)
	}
}

// TestPairingSession.cpp:141 PairingSessionTryDecodeMissingMRPParams: a
// structure without the parameters' tag leaves the defaults.
func TestCHIPPairingSessionTryDecodeMissingMRPParams(t *testing.T) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(2), 0x1234)
	w.End()
	b, _ := w.Bytes()
	p, found, err := decodeInStruct(b)
	if err != nil || found || p.MRP() != exchange.DefaultSessionParams() {
		t.Fatalf("%+v, %v, %v", p, found, err)
	}
}

// TestPairingSession.cpp:281 TestDecodeSessionParameters, cases 1-8 (lines 284-366).
func TestCHIPDecodeSessionParameters(t *testing.T) {
	type tc struct {
		name                     string
		idle, active             uint32
		threshold                uint16
		version                  bool
		dm, im, maxPaths         uint16
		spec                     uint32
		future, noEnd, wantError bool
	}
	for _, c := range []tc{
		{name: "1. Empty parameters"},
		{name: "2. Only MRP parameters", idle: 1200, active: 2200, threshold: 450},
		{name: "3. All parameters", idle: 1600, active: 2100, threshold: 1300, version: true, dm: 1, im: 2, spec: 1, maxPaths: 10},
		{name: "4. Maximum Value of All parameters", idle: 0xFFFFFFFF, active: 0xFFFFFFFF, threshold: 0xFFFF, version: true, dm: 0xFFFF, im: 0xFFFF, spec: 0xFFFFFFFF, maxPaths: 0xFFFF},
		{name: "5. All parameters AND Test for Future Proofing", idle: 1600, active: 2100, threshold: 1300, version: true, dm: 1, im: 2, spec: 1, maxPaths: 10, future: true},
		{name: "6. All parameters AND Exclude End Container", idle: 1500, active: 2500, threshold: 1500, version: true, dm: 1, im: 2, spec: 1, maxPaths: 10, noEnd: true, wantError: true},
		{name: "7. Only MRP Params AND Exclude End Container", idle: 1500, active: 2500, threshold: 1500, noEnd: true, wantError: true},
		{name: "8. All parameters AND Test Future Proofing AND Exclude End Container", idle: 1500, active: 2500, threshold: 1500, version: true, dm: 1, im: 2, spec: 1, maxPaths: 10, future: true, noEnd: true, wantError: true},
	} {
		// EncodeSessionParamsHelper (line 182): the MRP tags always, then the versions, then tag 17.
		w := tlv.NewWriter()
		w.StartStruct(tlv.Anonymous())
		w.StartStruct(tlv.Context(1))
		w.Uint(tlv.Context(1), uint64(c.idle))
		w.Uint(tlv.Context(2), uint64(c.active))
		w.Uint(tlv.Context(3), uint64(c.threshold))
		if c.version {
			w.Uint(tlv.Context(4), uint64(c.dm))
			w.Uint(tlv.Context(5), uint64(c.im))
			w.Uint(tlv.Context(6), uint64(c.spec))
			w.Uint(tlv.Context(7), uint64(c.maxPaths))
		}
		if c.future {
			w.Uint(tlv.Context(17), 0x777666)
		}
		w.End()
		w.End()
		b, err := w.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if c.noEnd {
			// Drop the inner end of container: the outer one then closes the
			// inner structure and the message ends early (CHIP_END_OF_TLV at the outer exit).
			b = b[:len(b)-1]
		}
		p, _, err := decodeInStruct(b)
		if c.wantError {
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		ok := p.IdleInterval.Or(0) == c.idle && p.ActiveInterval.Or(0) == c.active && p.ActiveThreshold.Or(0) == c.threshold
		if c.version {
			ok = ok && p.DataModelRevision.Or(0) == c.dm && p.InteractionModelRevision.Or(0) == c.im &&
				p.SpecificationVersion.Or(0) == c.spec && p.MaxPathsPerInvoke.Or(0) == c.maxPaths
		}
		if !ok {
			t.Errorf("%s: decoded %+v", c.name, p)
		}
	}
}

// src/protocols/secure_channel/tests/TestPASESession.cpp:203
// SecurePairingWaitTest: an empty or 8-byte salt is refused, Test Set #01 accepted.
func TestCHIPSecurePairingWait(t *testing.T) {
	w := newWorld(t)
	for _, salt := range [][]byte{nil, []byte("saltSalt")} {
		v := testVerifier
		v.Salt = salt
		if _, err := NewResponder(ResponderConfig{Sessions: w.dev.sm, Dispatcher: w.dev.disp, Clock: w.clk, Verifier: v}); !errors.Is(err, ErrInvalidParameter) {
			t.Errorf("salt %q: %v", salt, err)
		}
	}
	if _, err := NewResponder(ResponderConfig{Sessions: w.dev.sm, Dispatcher: w.dev.disp, Clock: w.clk, Verifier: testVerifier}); err != nil {
		t.Fatal(err)
	}
}

// TestPASESession.cpp:239 SecurePairingStartTest: missing arguments fail;
// Pair sends PBKDFParamRequest (and the peer, with no handler, acks it; nothing
// stays pending); a transport error makes Pair fail.
func TestCHIPSecurePairingStart(t *testing.T) {
	w := newWorld(t)
	if _, err := Pair(InitiatorConfig{Sessions: w.ctrl.sm, Exchanges: w.ctrl.ex, Clock: w.clk, Peer: w.dev.addr, Passcode: testPasscode}); err == nil {
		t.Fatal("Pair without Done accepted")
	}
	if _, _, err := w.pair(InitiatorConfig{}); err != nil {
		t.Fatal(err)
	}
	w.net.Flush()
	if ops := w.ops(w.ctrl); len(ops) != 1 || ops[0] != OpPBKDFParamRequest || w.net.Sent != 2 {
		t.Fatalf("sent %v, %d messages", ops, w.net.Sent)
	}
	w.ctrl.conn.fail = func([]byte) error { return errors.New("CHIP_ERROR_BAD_REQUEST") }
	if _, _, err := w.pair(InitiatorConfig{}); err == nil {
		t.Fatal("Pair succeeded over a failing transport")
	}
}

// handshake is SecurePairingHandshakeTestCommon (TestPASESession.cpp:282).
func handshake(t *testing.T, w *world, ctrlParams, devParams SessionParameters) (ctrl, dev *result) {
	t.Helper()
	_, dev, devFails := w.device(ResponderConfig{Params: devParams})
	_, ctrl, err := w.pair(InitiatorConfig{Params: ctrlParams})
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if ctrl.n != 1 || ctrl.err != nil || dev.n != 1 || len(*devFails) != 0 {
		t.Fatalf("commissioner %d %v, device %d %v", ctrl.n, ctrl.err, dev.n, *devFails)
	}
	// sTestPaseMessageCount: at least the five PASE messages.
	if w.net.Sent < 5 {
		t.Fatalf("%d messages", w.net.Sent)
	}
	w.exchangeBothWays(ctrl.est.Session, dev.est.Session)
	return ctrl, dev
}

// TestPASESession.cpp:404 SecurePairingHandshakeTest, 416
// WithCommissionerMRPTest, 429 WithDeviceMRPTest, 442 WithAllMRPTest: each
// side sees the other's MRP parameters.
func TestCHIPSecurePairingHandshake(t *testing.T) {
	mrp := func(idle, active uint32, th uint16) SessionParameters {
		return SessionParameters{IdleInterval: dm.Some(idle), ActiveInterval: dm.Some(active), ActiveThreshold: dm.Some(th)}
	}
	for _, c := range []struct {
		name      string
		ctrl, dev SessionParameters
	}{
		{"default", DefaultSessionParameters(), DefaultSessionParameters()},
		{"commissioner MRP", mrp(1000, 10000, 4000), DefaultSessionParameters()},
		{"device MRP", DefaultSessionParameters(), mrp(1000, 10000, 4000)},
		{"all MRP", mrp(1000, 10000, 4000), mrp(2000, 7000, 4000)},
	} {
		w := newWorld(t)
		ctrl, dev := handshake(t, w, c.ctrl, c.dev)
		if dev.est.Session.PeerParams() != c.ctrl.MRP() || ctrl.est.Session.PeerParams() != c.dev.MRP() {
			t.Errorf("%s: device sees %+v, commissioner sees %+v", c.name, dev.est.Session.PeerParams(), ctrl.est.Session.PeerParams())
		}
		if dev.est.PeerParams.SupportedTransports.Or(0) != 0 || ctrl.est.PeerParams.SupportedTransports.Or(0) != 0 {
			t.Errorf("%s: supported transports", c.name)
		}
	}
}

// TestPASESession.cpp:457 SecurePairingHandshakeWithPacketLossTest: two
// messages lost, MRP recovers, exactly two dropped.
func TestCHIPSecurePairingHandshakeWithPacketLoss(t *testing.T) {
	w := newWorld(t)
	left := 2
	w.dropIf = func(sniff) bool {
		if left > 0 {
			left--
			return true
		}
		return false
	}
	handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	if w.dropped != 2 {
		t.Fatalf("dropped %d", w.dropped)
	}
}

// TestPASESession.cpp:472 Msg3StatusReportSendFailureFailsResponderPairing:
// if PakeFinished cannot be sent, the device's attempt fails and no session remains.
func TestCHIPMsg3StatusReportSendFailure(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	armed := false
	w.dev.conn.fail = func(b []byte) error {
		h, n, herr := message.DecodeHeader(b)
		if herr == nil && h.Unsecured() && isStatusReport(b[n:]) {
			armed = true
			return errors.New("CHIP_ERROR_BAD_REQUEST")
		}
		return nil
	}
	_, ctrl, err := w.pair(InitiatorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if !armed || dev.n != 0 || len(*fails) != 1 {
		t.Fatalf("armed %v, established %d, failures %v", armed, dev.n, *fails)
	}
	if ctrl.n != 1 || ctrl.err == nil {
		t.Fatalf("commissioner: %d %v", ctrl.n, ctrl.err)
	}
}

func isStatusReport(b []byte) bool {
	ph, _, err := message.DecodeProtocolHeader(b)
	return err == nil && ph.Opcode == OpStatusReport
}

// TestPASESession.cpp:525 ResponderIgnoresResponseTimeoutWhileWaitingForPairing
// and 578 InitiatorIgnoresResponseTimeoutAfterPairingCompletes: time passing
// before an attempt or after success raises no error.
func TestCHIPIgnoreTimeoutsOutsideAttempt(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	w.clk.Advance(10 * time.Minute)
	if len(*fails) != 0 {
		t.Fatalf("waiting device failed: %v", *fails)
	}
	_, ctrl, _ := w.pair(InitiatorConfig{})
	w.run(time.Minute)
	w.clk.Advance(10 * time.Minute)
	if ctrl.n != 1 || ctrl.err != nil || dev.n != 1 || len(*fails) != 0 {
		t.Fatalf("commissioner %d %v, device %d %v", ctrl.n, ctrl.err, dev.n, *fails)
	}
}

// TestPASESession.cpp:674 SecurePairingHandshakeTCPParamsTest: supported
// transports and the TCP size reach the other side; MRP stays default.
func TestCHIPSecurePairingHandshakeTCPParams(t *testing.T) {
	w := newWorld(t)
	cp := SessionParameters{SupportedTransports: dm.Some[uint16](0x02), MaxTCPMessageSize: dm.Some[uint32](40000)}
	dp := SessionParameters{SupportedTransports: dm.Some[uint16](0x04), MaxTCPMessageSize: dm.Some[uint32](50000)}
	ctrl, dev := handshake(t, w, cp, dp)
	if dev.est.PeerParams.SupportedTransports != cp.SupportedTransports || dev.est.PeerParams.MaxTCPMessageSize != cp.MaxTCPMessageSize ||
		ctrl.est.PeerParams.SupportedTransports != dp.SupportedTransports || ctrl.est.PeerParams.MaxTCPMessageSize != dp.MaxTCPMessageSize {
		t.Fatalf("device sees %+v, commissioner %+v", dev.est.PeerParams, ctrl.est.PeerParams)
	}
	if dev.est.Session.PeerParams() != exchange.DefaultSessionParams() || ctrl.est.Session.PeerParams() != exchange.DefaultSessionParams() {
		t.Fatal("MRP parameters not default")
	}
}

// TestPASESession.cpp:745 PBKDFParamRequestWithoutTCPParametersUsesDefaults:
// a second commissioner without TCP parameters is seen without them.
func TestCHIPPBKDFParamRequestWithoutTCPParametersUsesDefaults(t *testing.T) {
	tcp := SessionParameters{SupportedTransports: dm.Some[uint16](0x02), MaxTCPMessageSize: dm.Some[uint32](40000)}
	for _, cp := range []SessionParameters{tcp, DefaultSessionParameters()} {
		w := newWorld(t)
		_, dev := handshake(t, w, cp, DefaultSessionParameters())
		if dev.est.PeerParams.SupportedTransports.Or(0) != cp.SupportedTransports.Or(0) || dev.est.PeerParams.MaxTCPMessageSize.Or(0) != cp.MaxTCPMessageSize.Or(0) {
			t.Fatalf("device sees %+v", dev.est.PeerParams)
		}
	}
}

// TestPASESession.cpp:849 PBKDFParamRequestWithoutSessionParametersUsesDefaults
// with EncodePBKDFParamRequestWithoutSessionParameters (line 816): random 0xA5,
// session ID 1, passcode ID 0, no PBKDF parameters, no session parameters. The
// device answers with PBKDFParamResponse and uses the default parameters.
func TestCHIPPBKDFParamRequestWithoutSessionParameters(t *testing.T) {
	w := newWorld(t)
	r, _, _ := w.device(ResponderConfig{})
	req := PBKDFParamRequest{InitiatorRandom: bytes.Repeat([]byte{0xA5}, 32), InitiatorSessionID: 1}
	b, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	rec := w.rawInitiator(OpPBKDFParamRequest, b)
	w.run(time.Second)
	if len(rec.ops) != 1 || rec.ops[0] != OpPBKDFParamResponse {
		t.Fatalf("got %v", rec.ops)
	}
	if r.attempt == nil || r.attempt.params != exchange.DefaultSessionParams() || r.attempt.peer != (SessionParameters{}) {
		t.Fatalf("attempt %+v", r.attempt)
	}
}

// TestPASESession.cpp:926 SecurePairingFailedHandshake: passcode 4321 against
// Test Set #01 fails once on each side.
func TestCHIPSecurePairingFailedHandshake(t *testing.T) {
	w := newWorld(t)
	_, dev, fails := w.device(ResponderConfig{})
	_, ctrl, err := w.pair(InitiatorConfig{Passcode: 4321})
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if dev.n != 0 || len(*fails) != 1 || ctrl.n != 1 || ctrl.err == nil {
		t.Fatalf("device %d %v, commissioner %d %v", dev.n, *fails, ctrl.n, ctrl.err)
	}
}

// TestPASESession.cpp:973 PASEVerifierSerializeTest, the vector part: Test
// Set #01 gives w0 and L of lines 71-81 (serialisation is CHIP's storage format).
func TestCHIPPASEVerifierVector(t *testing.T) {
	w0 := "b96170aae803346884724fe9a3b287c30330c2a660375d17bb205a8cf1aecb35"
	l := "0457f8ab79ee253ab6a8e46bb09e543ae422736de501e3db37d441fe344920d09548e4c18240630c4ff4913c53513839b7c07fcc0627a1b8573a149fcd1fa466cf"
	if hex.EncodeToString(testVerifier.W0) != w0 || hex.EncodeToString(testVerifier.L) != l {
		t.Fatalf("w0 %x\nL %x", testVerifier.W0, testVerifier.L)
	}
}

// TestPairingSession.cpp:528 InitiatorDelegateCalledSynchronously and 543
// InitiatorNoDoubleNotification, for our Done: an aborted initiator reports
// once, synchronously, and never again.
func TestCHIPInitiatorNoDoubleNotification(t *testing.T) {
	w := newWorld(t)
	w.device(ResponderConfig{})
	i, ctrl, err := w.pair(InitiatorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	i.Cancel()
	if ctrl.n != 1 || !errors.Is(ctrl.err, ErrCanceled) {
		t.Fatalf("Done %d times, %v", ctrl.n, ctrl.err)
	}
	i.Cancel()
	w.run(time.Hour)
	if ctrl.n != 1 {
		t.Fatalf("Done %d times", ctrl.n)
	}
}

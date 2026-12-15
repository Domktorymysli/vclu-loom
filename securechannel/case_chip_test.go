package securechannel

// Ports of the handshake tests of TestCASESession.cpp at
// 3e201930b3019c69194a6cc46f3505584dffdde0; each names its line. CHIP's loopback is the
// in-memory network with the fake clock; fault injection is the unexported fault hook.

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// caseHandshake runs CASE between the CHIP identities and checks both sides and an encrypted
// message each way (SecurePairingHandshakeTestCommon, :692).
func caseHandshake(t *testing.T, w *caseWorld, rcfg CASEResponderConfig, icfg CASEInitiatorConfig) (ctrl, dev *result) {
	t.Helper()
	_, dev, fails := w.responder(rcfg)
	_, ctrl, err := w.initiate(icfg)
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if ctrl.n != 1 || ctrl.err != nil || dev.n != 1 || len(*fails) != 0 {
		t.Fatalf("commissioner %d %v, device %d %v", ctrl.n, ctrl.err, dev.n, *fails)
	}
	c, d := ctrl.est.Session, dev.est.Session
	if c.PeerNode() != node01_01 || c.LocalNode() != node01_02 || c.FabricIndex() != 1 ||
		d.PeerNode() != node01_02 || d.LocalNode() != node01_01 || d.FabricIndex() != 1 {
		t.Fatalf("session context: ctrl %X/%X/%d, dev %X/%X/%d", c.LocalNode(), c.PeerNode(), c.FabricIndex(),
			d.LocalNode(), d.PeerNode(), d.FabricIndex())
	}
	w.exchangeBothWays(c, d)
	return ctrl, dev
}

// :563 SecurePairingWaitTest: a responder needs its sessions, dispatcher, clock and fabrics.
func TestCHIPCASEWaitTest(t *testing.T) {
	w := newCASEWorld(t)
	if _, err := NewCASEResponder(CASEResponderConfig{Sessions: w.dev.sm, Dispatcher: w.dev.disp, Clock: w.clk}); err == nil {
		t.Fatal("responder without fabrics")
	}
	if _, err := NewCASEResponder(CASEResponderConfig{Sessions: w.dev.sm, Dispatcher: w.dev.disp, Clock: w.clk, Fabrics: w.devFabrics}); err != nil {
		t.Fatal(err)
	}
}

// :591 SecurePairingStartTest: missing arguments fail; a good start sends Sigma1 and the
// device's ack only (no responder), nothing left to retransmit; a transport error fails the start.
func TestCHIPCASEStartTest(t *testing.T) {
	w := newCASEWorld(t)
	if _, err := EstablishCASE(CASEInitiatorConfig{Sessions: w.ctrl.sm, Exchanges: w.ctrl.ex, Clock: w.clk, Done: func(Established, error) {}}); err == nil {
		t.Fatal("no fabric table")
	}
	_, res, err := w.initiate(CASEInitiatorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Second)
	if w.net.Sent != 2 || !slices.Equal(w.ops(w.ctrl), []uint8{OpSigma1}) || res.n != 0 {
		t.Fatalf("sent %d, ops %v", w.net.Sent, w.ops(w.ctrl))
	}
	w.ctrl.conn.fail = func([]byte) error { return errSendForTest }
	if _, _, err := w.initiate(CASEInitiatorConfig{}); err == nil {
		t.Fatal("transport error not returned")
	}
}

// :640 EstablishSessionWithInvalidFabricClosesTheExchange: no table, index 0 or an unused
// index fail at once and leave nothing open.
func TestCHIPCASEInvalidFabric(t *testing.T) {
	w := newCASEWorld(t)
	for _, idx := range []uint8{0, 254} {
		cfg := CASEInitiatorConfig{Sessions: w.ctrl.sm, Exchanges: w.ctrl.ex, Clock: w.clk, Fabrics: w.ctrlFabrics,
			FabricIndex: idx, PeerNodeID: node01_01, Done: func(Established, error) {}}
		if _, err := EstablishCASE(cfg); !errors.Is(err, ErrInvalidParameter) {
			t.Fatalf("index %d: %v", idx, err)
		}
	}
	if w.net.Sent != 0 {
		t.Fatal("something was sent")
	}
}

// :740 SecurePairingHandshakeTest and :749 SecurePairingHandshakeServerTest: a very sleepy
// accessory (360000/100000/300 ms) and a non-sleepy commissioner (5000/300/4000 ms) see each
// other's MRP parameters; five messages (Sigma1, Sigma2, Sigma3, SigmaFinished, ack).
func TestCHIPCASEHandshake(t *testing.T) {
	mrp := func(idle, active uint32, th uint16) SessionParameters {
		return SessionParameters{IdleInterval: dm.Some(idle), ActiveInterval: dm.Some(active), ActiveThreshold: dm.Some(th)}
	}
	acc, com := mrp(360000, 100000, 300), mrp(5000, 300, 4000)
	w := newCASEWorld(t)
	ctrl, dev := caseHandshake(t, w, CASEResponderConfig{Params: acc}, CASEInitiatorConfig{Params: com})
	if dev.est.PeerParams.MRP() != com.MRP() || ctrl.est.PeerParams.MRP() != acc.MRP() {
		t.Fatalf("MRP: device sees %+v, commissioner sees %+v", dev.est.PeerParams, ctrl.est.PeerParams)
	}
	if !slices.Equal(w.ops(w.ctrl), []uint8{OpSigma1, OpSigma3}) || !slices.Equal(w.ops(w.dev), []uint8{OpSigma2, OpStatusReport}) {
		t.Fatalf("opcodes %v / %v", w.ops(w.ctrl), w.ops(w.dev))
	}
	// sTestCaseMessageCount (:415): everything before the encrypted echo.
	if n := unsecuredCount(w.world); n != 5 {
		t.Fatalf("%d handshake messages", n)
	}
	if dev.est.Resumed || ctrl.est.Resumed {
		t.Fatal("marked as resumed")
	}
}

// :802 SecurePairingHandshakeTCPParamsTest and :857 ...CustomMRPAndTCPParamsTest: supported
// transports and TCP sizes reach the other side.
func TestCHIPCASEHandshakeTCPParams(t *testing.T) {
	acc := DefaultSessionParameters()
	acc.SupportedTransports, acc.MaxTCPMessageSize = dm.Some[uint16](3), dm.Some[uint32](64000)
	com := SessionParameters{IdleInterval: dm.Some[uint32](5000), ActiveInterval: dm.Some[uint32](300),
		ActiveThreshold: dm.Some[uint16](4000), SupportedTransports: dm.Some[uint16](2), MaxTCPMessageSize: dm.Some[uint32](40000)}
	w := newCASEWorld(t)
	ctrl, dev := caseHandshake(t, w, CASEResponderConfig{Params: acc}, CASEInitiatorConfig{Params: com})
	if dev.est.PeerParams.SupportedTransports != com.SupportedTransports || dev.est.PeerParams.MaxTCPMessageSize != com.MaxTCPMessageSize ||
		ctrl.est.PeerParams.SupportedTransports != acc.SupportedTransports || ctrl.est.PeerParams.MaxTCPMessageSize != acc.MaxTCPMessageSize ||
		dev.est.PeerParams.MRP() != com.MRP() {
		t.Fatalf("device sees %+v, commissioner sees %+v", dev.est.PeerParams, ctrl.est.PeerParams)
	}
}

// :918 ClientReceivesBusyTest: two initiators at once; one completes, the other gets BUSY
// (R flag clear, acknowledging its Sigma1) and fails once.
func TestCHIPCASEClientReceivesBusy(t *testing.T) {
	w := newCASEWorld(t)
	_, dev, _ := w.responder(CASEResponderConfig{})
	_, c1, _ := w.initiate(CASEInitiatorConfig{})
	_, c2, _ := w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if c1.n != 1 || c1.err != nil || dev.n != 1 || c2.n != 1 {
		t.Fatalf("first %d %v, second %d, device %d", c1.n, c1.err, c2.n, dev.n)
	}
	var se *StatusError
	if !errors.As(c2.err, &se) || !se.Report.IsBusy() {
		t.Fatalf("second initiator: %v", c2.err)
	}
	busy := 0
	for _, s := range w.sniffed {
		if s.from == w.dev.addr && !s.secure && s.ph.Opcode == OpStatusReport {
			if r, _ := DecodeStatusReport(s.body); r.IsBusy() {
				busy++
				if s.ph.Reliable || !s.ph.Ack {
					t.Fatalf("BUSY flags R=%v A=%v", s.ph.Reliable, s.ph.Ack)
				}
			}
		}
	}
	if busy != 1 {
		t.Fatalf("%d BUSY reports", busy)
	}
}

// faultRun runs one handshake with a fault on one side and returns both outcomes.
func faultRun(t *testing.T, onInitiator bool, p caseFault, mutate func([]byte)) (ctrl, dev *result, fails []error, w *caseWorld) {
	t.Helper()
	w = newCASEWorld(t)
	hook := faultHook(func(q caseFault, b []byte) {
		if q == p {
			mutate(b)
		}
	})
	rcfg, icfg := CASEResponderConfig{}, CASEInitiatorConfig{}
	if onInitiator {
		icfg.fault = hook
	} else {
		rcfg.fault = hook
	}
	_, dev, f := w.responder(rcfg)
	_, ctrl, err := w.initiate(icfg)
	if err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	if ctrl.est.Session != nil || dev.n != 0 {
		t.Fatal("a session was established")
	}
	return ctrl, dev, *f, w
}

func flipFirst(b []byte) { b[0] ^= 0xFF }

// wantInvalidParam checks that n sent INVALID_PARAMETER.
func wantInvalidParam(t *testing.T, w *caseWorld, n *node) {
	t.Helper()
	for _, r := range w.statusFrom(n) {
		if r.General == Failure && r.Code == CodeInvalidParameter {
			return
		}
	}
	t.Fatal("no INVALID_PARAMETER report")
}

// :979 BadSignatureFailsCASE and the fault-injected cases :1032-1311: each corruption fails
// both sides once, the failing side reports INVALID_PARAMETER and names the cause.
func TestCHIPCASEFaults(t *testing.T) {
	for _, c := range []struct {
		name        string
		line        int
		onInitiator bool
		fault       caseFault
		detector    string // "initiator" or "responder": the side that finds the fault
		want        error
	}{
		{"CASECorruptSigma2Signature", 979, false, faultSigma2Signature, "initiator", ErrSignature},
		{"CASECorruptSigma3Signature", 979, true, faultSigma3Signature, "responder", ErrSignature},
		{"Sigma2NOCCorruption", 1032, false, faultSigma2NOC, "initiator", cert.ErrInvalid},
		{"Sigma2DecryptCorruption", 1066, false, faultTBE2Encrypted, "initiator", ErrDecrypt},
		{"Sigma2WrongFabricId", 1137, true, faultSigma2ResponderFabric, "initiator", ErrWrongFabric},
		{"Sigma2WrongPeerNodeId", 1172, true, faultSigma2ResponderNode, "initiator", ErrWrongPeerNode},
		{"Sigma3NOCCorruption", 1207, true, faultSigma3NOC, "responder", cert.ErrInvalid},
		{"Sigma3WrongFabricId", 1241, false, faultSigma3InitiatorFabric, "responder", ErrWrongFabric},
		{"Sigma3DecryptCorruption", 1276, true, faultTBE3Encrypted, "responder", ErrDecrypt},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctrl, _, fails, w := faultRun(t, c.onInitiator, c.fault, flipFirst)
			if len(fails) != 1 || ctrl.n != 1 {
				t.Fatalf("(:%d) failures: device %v, commissioner %d %v", c.line, fails, ctrl.n, ctrl.err)
			}
			got, reporter, other := ctrl.err, w.ctrl, fails[0]
			if c.detector == "responder" {
				got, reporter, other = fails[0], w.dev, ctrl.err
			}
			if !errors.Is(got, c.want) {
				t.Fatalf("(:%d) %v, want %v", c.line, got, c.want)
			}
			wantInvalidParam(t, w, reporter)
			var se *StatusError
			if !errors.As(other, &se) || se.Report.Code != CodeInvalidParameter {
				t.Fatalf("(:%d) other side: %v", c.line, other)
			}
		})
	}
}

// :1449 Sigma1WithoutSessionParametersUsesDefaults: a Sigma1 without session parameters is
// answered with Sigma2 and the device takes the Table 23 defaults.
func TestCHIPCASESigma1WithoutSessionParameters(t *testing.T) {
	w := newCASEWorld(t)
	r, _, _ := w.responder(CASEResponderConfig{})
	rec := w.rawInitiator(OpSigma1, sigma1For(t, w.ctrlFabrics.Get(1), node01_01, dm.Optional[SessionParameters]{}))
	w.run(time.Second)
	if !slices.Equal(rec.ops, []uint8{OpSigma2}) || r.attempt == nil {
		t.Fatalf("answers %v", rec.ops)
	}
	if r.attempt.peer != (SessionParameters{}) || r.attempt.params != exchange.DefaultSessionParams() {
		t.Fatalf("remote parameters %+v", r.attempt.peer)
	}
}

// :2740 SigmaErrorMapping: a decryption failure is ErrDecrypt, a bad signature ErrSignature
// (CHIP maps its own error codes; only the two classes carry over).
func TestCHIPCASESigmaErrorMapping(t *testing.T) {
	k := make([]byte, 16)
	if _, err := openWith(k, nonceTBE2, make([]byte, 20)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("decrypt: %v", err)
	}
	key, _ := mcrypto.GenerateKey()
	if mcrypto.Verify(key.PublicKey(), []byte("tbs"), make([]byte, 64)) {
		t.Fatal("zero signature verifies")
	}
}

// :2860 Sigma1BadDestinationIdTest and :2902 RejectedSigma1WithLargeMRPIntervalsUsesDefaultConfig:
// an unknown destination gets a reliable NO_SHARED_TRUST_ROOTS, one failure, and its
// retransmission uses the default MRP parameters, not the Sigma1's.
func TestCHIPCASESigma1BadDestinationID(t *testing.T) {
	for _, params := range []dm.Optional[SessionParameters]{
		dm.Some(DefaultSessionParameters()),
		dm.Some(SessionParameters{IdleInterval: dm.Some[uint32](0xFFFFFFFF), ActiveInterval: dm.Some[uint32](0xFFFFFFFF)}),
	} {
		w := newCASEWorld(t)
		_, dev, fails := w.responder(CASEResponderConfig{})
		random, _ := mcrypto.DRBG(32)
		key, _ := mcrypto.GenerateKey()
		dest := make([]byte, 32)
		dest[0] = 2
		b, _ := (&Sigma1{InitiatorRandom: random, DestinationID: dest, InitiatorEphPubKey: key.PublicKey(), SessionParams: params}).Encode()
		w.dropIf = func(s sniff) bool { return s.from == w.dev.addr && s.ph.Opcode == OpStatusReport && w.dropped == 0 }
		w.rawInitiator(OpSigma1, b)
		w.run(10 * time.Second)
		if dev.n != 0 || len(*fails) != 1 || !errors.Is((*fails)[0], ErrNoSharedRoot) {
			t.Fatalf("failures %v", *fails)
		}
		var reports []sniff
		for _, s := range w.sniffed {
			if s.from == w.dev.addr && s.ph.Opcode == OpStatusReport {
				reports = append(reports, s)
			}
		}
		if len(reports) < 2 || !reports[0].ph.Reliable {
			t.Fatalf("%d reports", len(reports))
		}
		r, _ := DecodeStatusReport(reports[0].body)
		if r.General != Failure || r.Code != CodeNoSharedTrustRoots {
			t.Fatalf("report %+v", r)
		}
		// The default idle interval is 500 ms (Table 23); the Sigma1 asked for 1 hour.
		if d := reports[1].at.Sub(reports[0].at); d > 2*time.Second {
			t.Fatalf("retransmitted after %v", d)
		}
	}
}

// :2398 SessionResumptionStorage: matching records resume (Sigma2_Resume, four messages);
// a responder without the record, a different secret, or no records fall back to Sigma2.
func TestCHIPCASESessionResumptionStorage(t *testing.T) {
	idA, _ := mcrypto.DRBG(16)
	secretA, _ := mcrypto.DRBG(32)
	secretB, _ := mcrypto.DRBG(32)
	ctrlRec := chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_01, ResumptionID: idA, SharedSecret: secretA})
	devRec := func(secret []byte) ResumptionRecord {
		return chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_02, ResumptionID: idA, SharedSecret: secret})
	}
	for i, c := range []struct {
		ctrl, dev *ResumptionRecord
		resumed   bool
	}{
		{&ctrlRec, ptr(devRec(secretA)), true},
		{&ctrlRec, nil, false},
		{&ctrlRec, ptr(devRec(secretB)), false},
		{nil, nil, false},
	} {
		w := newCASEWorld(t)
		cs, ds := NewMemoryResumption(0), NewMemoryResumption(0)
		if c.ctrl != nil {
			_ = cs.Save(*c.ctrl)
		}
		if c.dev != nil {
			_ = ds.Save(*c.dev)
		}
		_, dev, _ := w.responder(CASEResponderConfig{Resumption: ds})
		_, ctrl, _ := w.initiate(CASEInitiatorConfig{Resumption: cs})
		w.run(time.Minute)
		if ctrl.err != nil || ctrl.n != 1 || dev.n != 1 || ctrl.est.Resumed != c.resumed || dev.est.Resumed != c.resumed {
			t.Fatalf("vector %d: %v, resumed %v/%v", i, ctrl.err, ctrl.est.Resumed, dev.est.Resumed)
		}
		ops := w.ops(w.dev)
		wantCount := 5 // sTestCaseMessageCount
		if c.resumed {
			wantCount = 4 // sTestCaseResumptionMessageCount
		}
		if slices.Contains(ops, OpSigma2Resume) != c.resumed || slices.Contains(ops, OpSigma2) == c.resumed || unsecuredCount(w.world) != wantCount {
			t.Fatalf("vector %d: device ops %v, %d messages", i, ops, unsecuredCount(w.world))
		}
		if p := ctrl.est.Session.PeerNode(); p != node01_01 {
			t.Fatalf("vector %d: peer %X", i, p)
		}
		w.exchangeBothWays(ctrl.est.Session, dev.est.Session)
	}
}

func ptr[T any](v T) *T { return &v }

func unsecuredCount(w *world) int {
	n := 0
	for _, s := range w.sniffed {
		if !s.secure {
			n++
		}
	}
	return n
}

// :2504 Sigma3StatusReportSendFailureFailsResponderWithoutSavingResumption: the device cannot
// send SigmaFinished: it fails once and saves nothing.
func TestCHIPCASESigmaFinishedSendFailureResponder(t *testing.T) {
	w := newCASEWorld(t)
	store := &countingStore{ResumptionStore: NewMemoryResumption(0)}
	_, dev, fails := w.responder(CASEResponderConfig{Resumption: store})
	armed := failFirstStatusReport(w.dev)
	_, _, _ = w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if *armed || len(*fails) != 1 || dev.n != 0 || store.saves != 0 {
		t.Fatalf("armed %v, failures %v, established %d, saves %d", *armed, *fails, dev.n, store.saves)
	}
}

// :2563 Sigma2ResumeStatusReportSendFailureFailsInitiatorWithoutSavingResumption: the
// commissioner cannot send SigmaFinished after Sigma2_Resume: it fails and nobody saves.
func TestCHIPCASESigmaFinishedSendFailureInitiator(t *testing.T) {
	w := newCASEWorld(t)
	id, _ := mcrypto.DRBG(16)
	secret, _ := mcrypto.DRBG(32)
	cs := &countingStore{ResumptionStore: NewMemoryResumption(0)}
	ds := &countingStore{ResumptionStore: NewMemoryResumption(0)}
	_ = cs.ResumptionStore.Save(chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_01, ResumptionID: id, SharedSecret: secret}))
	_ = ds.ResumptionStore.Save(chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_02, ResumptionID: id, SharedSecret: secret}))
	_, dev, _ := w.responder(CASEResponderConfig{Resumption: ds})
	armed := failFirstStatusReport(w.ctrl)
	_, ctrl, _ := w.initiate(CASEInitiatorConfig{Resumption: cs})
	w.run(time.Minute)
	if *armed || ctrl.n != 1 || ctrl.err == nil || dev.n != 0 || cs.saves != 0 || ds.saves != 0 {
		t.Fatalf("armed %v, initiator %v, device %d, saves %d/%d", *armed, ctrl.err, dev.n, cs.saves, ds.saves)
	}
}

// :2637 FaultInjectedSigma2ResumeMICCorruptionSurfacesCaseSpecificCode: a corrupted
// Sigma2_Resume MIC is ErrResumeMIC on the commissioner; the device saves nothing.
func TestCHIPCASESigma2ResumeMICCorruption(t *testing.T) {
	w := newCASEWorld(t)
	id, _ := mcrypto.DRBG(16)
	secret, _ := mcrypto.DRBG(32)
	cs := NewMemoryResumption(0)
	ds := &countingStore{ResumptionStore: NewMemoryResumption(0)}
	_ = cs.Save(chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_01, ResumptionID: id, SharedSecret: secret}))
	_ = ds.ResumptionStore.Save(chipRecord(t, ResumptionRecord{FabricIndex: 1, PeerNodeID: node01_02, ResumptionID: id, SharedSecret: secret}))
	_, dev, _ := w.responder(CASEResponderConfig{Resumption: ds, fault: func(p caseFault, b []byte) {
		if p == faultSigma2ResumeMIC {
			flipFirst(b)
		}
	}})
	_, ctrl, _ := w.initiate(CASEInitiatorConfig{Resumption: cs})
	w.run(time.Minute)
	if !errors.Is(ctrl.err, ErrResumeMIC) || dev.n != 0 || ds.saves != 0 {
		t.Fatalf("initiator %v, device %d, saves %d", ctrl.err, dev.n, ds.saves)
	}
}

// chipRecord binds a record to the CHIP test fabric (Root01, fabric 0xFAB000000000001D).
func chipRecord(t *testing.T, r ResumptionRecord) ResumptionRecord {
	r.RootPublicKey, r.FabricID = vec(t, "sTestCert_Root01_PublicKey"), fabric1D
	return r
}

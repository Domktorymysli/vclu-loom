package securechannel

// CASE rules of the Matter Core Specification 1.6.1 (sections cited) and the end-to-end and
// negative cases: certificate hierarchies from internal/testca, both roles on the in-memory network.

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// issuedWorld puts ctrl (node 2) and dev (node 1) on fabric 0xF00D under their CAs.
func issuedWorld(t *testing.T, ctrlCA, devCA *testca.CA, ctrlBuild, devBuild time.Time, ctrlCATs ...uint32) *caseWorld {
	t.Helper()
	w := &caseWorld{world: newWorld(t)}
	w.devFabrics, _ = issuedTable(t, devCA, 0xF00D, 1, devBuild)
	ch, err := ctrlCA.Issue(0xF00D, 2, ctrlCATs...)
	if err != nil {
		t.Fatal(err)
	}
	if w.ctrlFabrics, err = fabric.New(fabric.Config{Store: storage.NewMemory(), BuildTime: ctrlBuild}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ctrlFabrics.Add(fabric.NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key, IPK: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *caseWorld) initiateIssued(cfg CASEInitiatorConfig) *result {
	w.t.Helper()
	cfg.PeerNodeID = 1
	_, res, err := w.initiate(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return res
}

// 4.14.2.3, 4.14.2.7: with an RCAC/ICAC/NOC hierarchy and CATs, both sides establish, see
// each other's node IDs, fabric and the initiator's CATs, and exchange encrypted messages
// both ways (the CASE nonce uses the sender's node ID, 4.8.1.1). Then the session resumes
// twice (4.14.2.2), each time under a new resumption ID, also from a storage-backed record
// read back after a restart.
func TestCASEEndToEndWithResumption(t *testing.T) {
	ca := newCA(t, true, testca.DefaultNotBefore, testca.DefaultNotAfter)
	cats := []uint32{0x00010001, 0xABCD0002}
	w := issuedWorld(t, ca, ca, caseBuild, caseBuild, cats...)
	devStore := storage.NewMemory()
	ctrlRes, devRes := NewMemoryResumption(0), NewStoreResumption(devStore, 0)
	r, dev, fails := w.responder(CASEResponderConfig{Resumption: devRes})
	ctrl := w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 || len(*fails) != 0 {
		t.Fatalf("CASE: %v %v", ctrl.err, *fails)
	}
	d, c := dev.est.Session, ctrl.est.Session
	if d.PeerNode() != 2 || d.LocalNode() != 1 || c.PeerNode() != 1 || c.LocalNode() != 2 ||
		!slices.Equal(d.PeerCATs(), cats) || len(c.PeerCATs()) != 0 || d.Kind() != session.CASE {
		t.Fatalf("context %X %X %v / %X %X %v", d.LocalNode(), d.PeerNode(), d.PeerCATs(), c.LocalNode(), c.PeerNode(), c.PeerCATs())
	}
	w.exchangeBothWays(c, d)
	first, err := ctrlRes.FindByPeer(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	devFirst, err := devRes.FindByPeer(1, 2)
	if err != nil || !bytes.Equal(first.ResumptionID, devFirst.ResumptionID) || !bytes.Equal(first.SharedSecret, devFirst.SharedSecret) {
		t.Fatalf("records differ: %v", err)
	}

	last := first.ResumptionID
	for round, store := range []ResumptionStore{devRes, NewStoreResumption(devStore, 0)} {
		r.Close()
		var dev2 *result
		r, dev2, fails = w.responder(CASEResponderConfig{Resumption: store})
		ctrl2 := w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
		w.run(time.Minute)
		if ctrl2.err != nil || dev2.n != 1 || !ctrl2.est.Resumed || !dev2.est.Resumed || len(*fails) != 0 {
			t.Fatalf("round %d: %v %v, resumed %v/%v", round, ctrl2.err, *fails, ctrl2.est.Resumed, dev2.est.Resumed)
		}
		if !slices.Equal(dev2.est.Session.PeerCATs(), cats) || dev2.est.Session.PeerNode() != 2 {
			t.Fatalf("round %d: resumed context", round)
		}
		w.exchangeBothWays(ctrl2.est.Session, dev2.est.Session)
		rec, _ := ctrlRes.FindByPeer(1, 1)
		if bytes.Equal(rec.ResumptionID, last) || !bytes.Equal(rec.SharedSecret, first.SharedSecret) {
			t.Fatalf("round %d: resumption ID not renewed", round)
		}
		last = rec.ResumptionID
	}
}

// 4.14.2.3 Validate Sigma1 Destination ID step 2 and Validate Sigma2/Sigma3 step 5.c: a device
// on another root answers NO_SHARED_TRUST_ROOTS; a NOC from another root (same fabric and
// node IDs, same key) is refused by the responder in Sigma3 and by the initiator in Sigma2.
func TestCASEWrongRoot(t *testing.T) {
	ca1 := newCA(t, false, testca.DefaultNotBefore, testca.DefaultNotAfter)
	ca2 := newCA(t, false, testca.DefaultNotBefore, testca.DefaultNotAfter)

	w := issuedWorld(t, ca1, ca2, caseBuild, caseBuild)
	_, dev, fails := w.responder(CASEResponderConfig{})
	ctrl := w.initiateIssued(CASEInitiatorConfig{})
	w.run(time.Minute)
	var se *StatusError
	if !errors.As(ctrl.err, &se) || se.Report.Code != CodeNoSharedTrustRoots || dev.n != 0 || !errors.Is((*fails)[0], ErrNoSharedRoot) {
		t.Fatalf("other root: %v %v", ctrl.err, *fails)
	}

	for _, initiatorSide := range []bool{true, false} {
		w := issuedWorld(t, ca1, ca1, caseBuild, caseBuild)
		var f *fabric.Fabric
		var node uint64
		if initiatorSide {
			f, node = w.ctrlFabrics.Get(1), 2
		} else {
			f, node = w.devFabrics.Get(1), 1
		}
		nocCert, _ := cert.ParseTLV(f.NOC())
		other, err := ca2.NOC(0xF00D, node, nil, nocCert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		otherTLV, _ := other.EncodeTLV()
		if len(otherTLV) != len(f.NOC()) {
			t.Fatalf("NOC lengths %d %d", len(otherTLV), len(f.NOC()))
		}
		hook := faultHook(func(p caseFault, b []byte) {
			if p == faultSigma3NOC || p == faultSigma2NOC {
				copy(b, otherTLV)
			}
		})
		rcfg, icfg := CASEResponderConfig{}, CASEInitiatorConfig{}
		if initiatorSide {
			icfg.fault = hook
		} else {
			rcfg.fault = hook
		}
		_, dev, fails := w.responder(rcfg)
		ctrl := w.initiateIssued(icfg)
		w.run(time.Minute)
		failure := ctrl.err
		if initiatorSide {
			failure = (*fails)[0]
		}
		if dev.n != 0 || ctrl.est.Session != nil || !errors.Is(failure, cert.ErrCANotFound) {
			t.Fatalf("NOC from another root (initiator side %v): %v", initiatorSide, failure)
		}
	}
}

// tableFor issues node on fabric 0xF00D from ca with a validity window and adds it to a table.
func tableFor(t *testing.T, ca *testca.CA, node uint64, notBefore, notAfter uint32, cfg fabric.Config) *fabric.Table {
	t.Helper()
	ca.NotBefore, ca.NotAfter = notBefore, notAfter
	ch, err := ca.Issue(0xF00D, node)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = storage.NewMemory()
	tb, err := fabric.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Add(fabric.NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key, IPK: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	return tb
}

// 3.5.6 with the fabric table's policy: a peer NOC expired at the responder's Last Known Good
// Time is refused in Sigma3; with a trusted time the initiator refuses an expired responder
// NOC in Sigma2; a peer NOC not yet valid at Last Known Good Time is accepted, as that time is
// only a lower bound of the real one.
func TestCASEExpiredCertificate(t *testing.T) {
	const expired, future = 800_000_000, 900_000_000 // 2025-05-07, 2028-07-09
	early := fabric.Config{BuildTime: cert.EpochTime(700_000_000)}
	late := fabric.Config{BuildTime: caseBuild}
	ca := newCA(t, true, testca.DefaultNotBefore, testca.DefaultNotAfter)
	for _, c := range []struct {
		name               string
		ctrl, dev          *fabric.Table
		devFails, ctrlFail error
	}{
		{"initiator NOC expired at the device's LKGT",
			tableFor(t, ca, 2, testca.DefaultNotBefore, expired, early), tableFor(t, ca, 1, testca.DefaultNotBefore, 0, late),
			cert.ErrExpired, nil},
		{"responder NOC expired at the controller's trusted time",
			tableFor(t, ca, 2, testca.DefaultNotBefore, 0, fabric.Config{Now: func() (time.Time, bool) { return caseBuild, true }}),
			tableFor(t, ca, 1, testca.DefaultNotBefore, expired, early),
			nil, cert.ErrExpired},
		{"initiator NOC not yet valid at the device's LKGT",
			tableFor(t, ca, 2, future, 0, late), tableFor(t, ca, 1, testca.DefaultNotBefore, 0, late),
			nil, nil},
	} {
		w := &caseWorld{world: newWorld(t), ctrlFabrics: c.ctrl, devFabrics: c.dev}
		_, dev, fails := w.responder(CASEResponderConfig{})
		ctrl := w.initiateIssued(CASEInitiatorConfig{})
		w.run(time.Minute)
		switch {
		case c.devFails != nil:
			if dev.n != 0 || len(*fails) != 1 || !errors.Is((*fails)[0], c.devFails) || ctrl.err == nil {
				t.Fatalf("%s: %v / %v", c.name, *fails, ctrl.err)
			}
		case c.ctrlFail != nil:
			if dev.n != 0 || !errors.Is(ctrl.err, c.ctrlFail) {
				t.Fatalf("%s: %v / %v", c.name, *fails, ctrl.err)
			}
		default:
			if dev.n != 1 || ctrl.err != nil {
				t.Fatalf("%s: %v / %v", c.name, *fails, ctrl.err)
			}
		}
	}
}

// A replayed Sigma1 (the same initiatorRandom on a new exchange) is refused with
// INVALID_PARAMETER (4.14.2.4: a node MAY remember destination identifiers); a duplicate
// datagram is dropped by the message layer.
func TestCASEReplayedSigma1(t *testing.T) {
	w := newCASEWorld(t)
	_, dev, fails := w.responder(CASEResponderConfig{})
	_, ctrl, _ := w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatal(ctrl.err)
	}
	var sigma1 sniff
	for _, s := range w.sniffed {
		if s.ph.Opcode == OpSigma1 && !s.secure {
			sigma1 = s
		}
	}
	w.dev.sm.Receive(transportPacket(w.ctrl.addr, w.dev.addr, sigma1.raw))
	w.run(time.Second)
	if len(*fails) != 0 {
		t.Fatalf("duplicate datagram processed: %v", *fails)
	}
	rec := w.rawInitiator(OpSigma1, sigma1.body)
	w.run(time.Minute)
	if len(*fails) != 1 || !errors.Is((*fails)[0], ErrReplay) || !slices.Equal(rec.ops, []uint8{OpStatusReport}) {
		t.Fatalf("replay: %v, answers %v", *fails, rec.ops)
	}
	if r, _ := DecodeStatusReport(rec.payloads[0]); r.Code != CodeInvalidParameter {
		t.Fatalf("report %+v", r)
	}
}

// Malformed input: a Sigma1 that is not TLV, one with an off-curve ephemeral key or session
// ID 0, and a malformed Sigma3 after a good Sigma1 are each one INVALID_PARAMETER and one
// failure; nothing panics and no session appears.
func TestCASEMalformed(t *testing.T) {
	w := newCASEWorld(t)
	_, dev, fails := w.responder(CASEResponderConfig{})
	f := w.ctrlFabrics.Get(1)
	good := func(mut func(*Sigma1)) []byte {
		m, _ := DecodeSigma1(sigma1For(t, f, node01_01, dm.Some(DefaultSessionParameters())))
		if mut != nil {
			mut(&m) // the fields changed here are not in the destination identifier
		}
		b, _ := m.Encode()
		return b
	}
	offCurve := bytes.Repeat([]byte{4}, 65)
	inputs := [][]byte{
		{0x15, 0x30, 0x01, 0x01},
		good(func(m *Sigma1) { m.InitiatorEphPubKey = offCurve }),
		good(func(m *Sigma1) { m.InitiatorSessionID = 0 }),
	}
	for i, b := range inputs {
		rec := w.rawInitiator(OpSigma1, b)
		w.run(time.Minute)
		if len(*fails) != i+1 || len(rec.ops) != 1 || rec.ops[0] != OpStatusReport {
			t.Fatalf("input %d: failures %v, answers %v", i, *fails, rec.ops)
		}
		if r, _ := DecodeStatusReport(rec.payloads[0]); r.Code != CodeInvalidParameter {
			t.Fatalf("input %d: report %+v", i, r)
		}
	}
	rec := w.rawInitiator(OpSigma1, good(nil))
	w.run(time.Second)
	rec.send(t, OpSigma3, []byte{0x15, 0x30, 0x01, 0x11})
	w.run(time.Minute)
	if len(*fails) != 4 || !slices.Equal(rec.ops, []uint8{OpSigma2, OpStatusReport}) || dev.n != 0 {
		t.Fatalf("malformed Sigma3: %v, answers %v", *fails, rec.ops)
	}
}

// Attempt timeouts: a responder left after Sigma2 fails with ErrTimeout after 15 s, frees itself and
// takes the next Sigma1; an initiator without a responder fails once.
func TestCASETimeouts(t *testing.T) {
	w := newCASEWorld(t)
	r, dev, fails := w.responder(CASEResponderConfig{})
	w.rawInitiator(OpSigma1, sigma1For(t, w.ctrlFabrics.Get(1), node01_01, dm.Some(DefaultSessionParameters())))
	w.run(time.Second)
	if r.attempt == nil {
		t.Fatal("no attempt")
	}
	w.clk.Advance(15 * time.Second) // review item 3: a recorded Sigma1 holds the slot at most 15 s
	w.net.Flush()
	if r.attempt != nil || len(*fails) != 1 || !errors.Is((*fails)[0], ErrTimeout) {
		t.Fatalf("responder timeout: %v", *fails)
	}
	_, ctrl, _ := w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatalf("after the timeout: %v", ctrl.err)
	}

	w2 := newCASEWorld(t)
	_, lone, _ := w2.initiate(CASEInitiatorConfig{})
	w2.run(time.Hour)
	if lone.n != 1 || lone.err == nil {
		t.Fatalf("initiator without responder: %d %v", lone.n, lone.err)
	}
}

// Review note (a): PASE and CASE responders share the Secure Channel protocol; after PASE
// succeeded, CASE still reaches the device.
func TestCASEAfterPASE(t *testing.T) {
	w := newCASEWorld(t)
	handshake(t, w.world, DefaultSessionParameters(), DefaultSessionParameters())
	_, dev, _ := w.responder(CASEResponderConfig{})
	_, ctrl, _ := w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatalf("CASE after PASE: %v", ctrl.err)
	}
	w.exchangeBothWays(ctrl.est.Session, dev.est.Session)
}

// 4.14.2.3 SigmaFinished: received out of order it is ignored, on both sides.
func TestCASEUnexpectedSigmaFinishedIgnored(t *testing.T) {
	w := newCASEWorld(t)
	r, dev, fails := w.responder(CASEResponderConfig{})
	rec := w.rawInitiator(OpSigma1, sigma1For(t, w.ctrlFabrics.Get(1), node01_01, dm.Some(DefaultSessionParameters())))
	w.run(time.Second)
	fin := secureChannelReport(CodeSessionEstablishmentSuccess)
	rec.send(t, OpStatusReport, fin.Append(nil))
	w.run(time.Second)
	if r.attempt == nil || len(*fails) != 0 || dev.n != 0 {
		t.Fatalf("responder took an early SigmaFinished: %v", *fails)
	}
}

// Secrets are wiped once the handshake is over (ephemeral shared secret, IPK, session keys).
func TestCASEWipesSecrets(t *testing.T) {
	w := newCASEWorld(t)
	w.responder(CASEResponderConfig{})
	i, ctrl, _ := w.initiate(CASEInitiatorConfig{})
	w.run(time.Minute)
	if ctrl.err != nil {
		t.Fatal(ctrl.err)
	}
	for _, b := range [][]byte{i.secret, i.ipk, i.keys.I2R, i.keys.R2I, i.keys.AttestationChallenge} {
		if len(b) == 0 || !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("not wiped: %x", b)
		}
	}
	if i.eph != nil {
		t.Fatal("ephemeral key kept")
	}
}

// 4.14.2.3 message format: Sigma1 and Sigma3 carry the I flag, Sigma2 does not; all are
// reliable and on one exchange.
func TestSpecCASEFlow(t *testing.T) {
	w := newCASEWorld(t)
	w.responder(CASEResponderConfig{})
	if _, _, err := w.initiate(CASEInitiatorConfig{}); err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	var xid uint16
	for i, s := range w.sniffed {
		if s.secure || s.ph.Protocol != message.ProtocolSecureChannel || s.ph.IsStandaloneAck() {
			continue
		}
		if i == 0 {
			xid = s.ph.ExchangeID
		}
		wantI := s.ph.Opcode == OpSigma1 || s.ph.Opcode == OpSigma3
		if s.ph.Initiator != wantI || !s.ph.Reliable || s.ph.ExchangeID != xid {
			t.Fatalf("opcode %#x: I %v R %v exchange %d", s.ph.Opcode, s.ph.Initiator, s.ph.Reliable, s.ph.ExchangeID)
		}
	}
}

// 4.14.2.6: the session keys are Crypto_KDF over IPK || Hash(Msg1 || Msg2 || Msg3) with
// "SessionKeys"; the resumed keys use "SessionResumptionKeys" and initiatorRandom ||
// ResumptionID. Both sides derive the same keys, checked by the encrypted echo above; here the
// key schedule helpers are checked against direct computation.
func TestSpecCASEKeySchedule(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, 32)
	random := bytes.Repeat([]byte{2}, 32)
	id := bytes.Repeat([]byte{3}, 16)
	mic, err := resumeMIC(secret, random, id, infoS1RK, nonceResume1)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := mcrypto.KDF(secret, append(append([]byte{}, random...), id...), []byte("Sigma1_Resume"), 16)
	want, _ := sealWith(k, []byte{0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x53, 0x31}, nil)
	if !bytes.Equal(mic, want) || len(mic) != 16 {
		t.Fatalf("Resume1MIC %x", mic)
	}
	if !checkResumeMIC(mic, secret, random, id, infoS1RK, nonceResume1) || checkResumeMIC(mic, secret, random, id, infoS2RK, nonceResume2) {
		t.Fatal("MIC check")
	}
	for _, c := range []struct{ got, want string }{
		{string(infoS2K), "Sigma2"}, {string(infoS3K), "Sigma3"}, {string(infoS2RK), "Sigma2_Resume"},
		{string(nonceTBE2), "NCASE_Sigma2N"}, {string(nonceTBE3), "NCASE_Sigma3N"}, {string(nonceResume2), "NCASE_SigmaS2"},
	} {
		if c.got != c.want {
			t.Fatalf("%q != %q", c.got, c.want)
		}
	}
}

// addOther puts a fabric of another root, fabric 0xBEEF, node id, at index 1 of tb.
func addOther(t *testing.T, tb *fabric.Table, node uint64) {
	t.Helper()
	ch, err := newCA(t, true, testca.DefaultNotBefore, testca.DefaultNotAfter).Issue(0xBEEF, node)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Add(fabric.NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key, IPK: make([]byte, 16), Index: 1}); err != nil {
		t.Fatal(err)
	}
}

// firstResumption establishes CASE with resumption records on both sides.
func firstResumption(t *testing.T) (w *caseWorld, r *CASEResponder, ctrlRes, devRes *StoreResumption, dev *result) {
	t.Helper()
	ca := newCA(t, true, testca.DefaultNotBefore, testca.DefaultNotAfter)
	w = issuedWorld(t, ca, ca, caseBuild, caseBuild, 0x00010001)
	ctrlRes, devRes = NewMemoryResumption(0), NewMemoryResumption(0)
	r, dev, _ = w.responder(CASEResponderConfig{Resumption: devRes})
	ctrl := w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
	w.run(time.Minute)
	if ctrl.err != nil || dev.n != 1 {
		t.Fatalf("first CASE: %v", ctrl.err)
	}
	return w, r, ctrlRes, devRes, dev
}

// Review item 1, RemoveFabric (11.18.6.12): removing the fabric closes its CASE sessions and
// deletes its resumption records, so the old controller cannot resume, also after the index is
// reused by another fabric.
func TestCASERemoveFabricEndsResumption(t *testing.T) {
	w, _, ctrlRes, devRes, dev := firstResumption(t)
	if err := w.devFabrics.Remove(1); err != nil {
		t.Fatal(err)
	}
	if dev.est.Session.Active() {
		t.Fatal("session of the removed fabric still open")
	}
	if _, err := devRes.FindByPeer(1, 2); !errors.Is(err, ErrNoResumption) {
		t.Fatalf("record of the removed fabric kept: %v", err)
	}
	addOther(t, w.devFabrics, 1)
	ctrl := w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
	w.run(time.Minute)
	var se *StatusError
	if !errors.As(ctrl.err, &se) || se.Report.Code != CodeNoSharedTrustRoots || ctrl.est.Session != nil {
		t.Fatalf("resumed after removal: %v", ctrl.err)
	}
}

// Review item 1, defence in depth: a record left behind (here by a responder not running when
// the fabric was removed) names its root and fabric ID, so it does not resume on the fabric
// that reused the index, on the responder nor on the initiator.
func TestCASEStaleRecordOnReusedIndex(t *testing.T) {
	w, r, ctrlRes, devRes, _ := firstResumption(t)
	r.Close()
	if err := w.devFabrics.Remove(1); err != nil {
		t.Fatal(err)
	}
	if _, err := devRes.FindByPeer(1, 2); err != nil {
		t.Fatal("the test needs the stale record")
	}
	addOther(t, w.devFabrics, 1)
	_, dev, fails := w.responder(CASEResponderConfig{Resumption: devRes})
	ctrl := w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
	w.run(time.Minute)
	if dev.n != 0 || ctrl.est.Session != nil || len(*fails) != 1 || !errors.Is((*fails)[0], ErrNoSharedRoot) {
		t.Fatalf("stale record on the device: %v %v", ctrl.err, *fails)
	}

	if err := w.ctrlFabrics.Remove(1); err != nil {
		t.Fatal(err)
	}
	addOther(t, w.ctrlFabrics, 2)
	n := len(w.sniffed)
	w.initiateIssued(CASEInitiatorConfig{Resumption: ctrlRes})
	w.run(time.Minute)
	for _, s := range w.sniffed[n:] {
		if s.ph.Opcode == OpSigma1 {
			if m, err := DecodeSigma1(s.body); err != nil || m.Resumption() {
				t.Fatalf("initiator offered a stale record: %v", err)
			}
		}
	}
}

package securechannel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Errors of a CASE attempt (CHIP's CHIP_ERROR_CASE_* where it has one).
var (
	ErrNoSharedRoot  = errors.New("securechannel: no fabric matches the destination identifier")
	ErrDecrypt       = errors.New("securechannel: CASE encrypted data does not verify")
	ErrSignature     = errors.New("securechannel: CASE signature does not verify")
	ErrWrongFabric   = errors.New("securechannel: peer NOC is on another fabric")
	ErrWrongPeerNode = errors.New("securechannel: responder NOC has another node ID")
	ErrResumeMIC     = errors.New("securechannel: resumption MIC does not verify")
	ErrReplay        = errors.New("securechannel: Sigma1 seen before")
)

// Defaults for the CASE configurations.
const (
	// DefaultCASEResponderTimeout bounds one attempt on the responder, from Sigma1 to the
	// last message. The spec gives none; CHIP waits 30 s plus MRP time. Shorter, because one
	// recorded Sigma1 holds the single attempt slot this long (see CONFORMANCE.md).
	DefaultCASEResponderTimeout = 15 * time.Second
	// replayMemory is how many recent Sigma1 initiator randoms the responder rejects (4.14.2.4).
	replayMemory = 64
)

// caseFault names the points where tests corrupt a handshake (CHIP's CHIP_FAULT_INJECT).
type caseFault uint8

const (
	faultDestinationID caseFault = iota + 1
	faultSigma2NOC
	faultSigma2Signature
	faultTBE2Encrypted
	faultSigma2ResponderFabric
	faultSigma2ResponderNode
	faultSigma3NOC
	faultSigma3Signature
	faultTBE3Encrypted
	faultSigma3InitiatorFabric
	faultSigma2ResumeMIC
)

type faultHook func(caseFault, []byte)

func (f faultHook) bytes(p caseFault, b []byte) {
	if f != nil {
		f(p, b)
	}
}

func (f faultHook) id(p caseFault, v uint64) uint64 {
	if f == nil {
		return v
	}
	b := binary.BigEndian.AppendUint64(nil, v)
	f(p, b)
	return binary.BigEndian.Uint64(b)
}

// CASEResponderConfig configures the responder side of CASE (a device).
type CASEResponderConfig struct {
	Sessions   *session.Manager
	Dispatcher *Dispatcher
	Clock      clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post    func(func())
	Fabrics *fabric.Table
	// Resumption, when set, resumes sessions and records new ones (4.14.2.2).
	Resumption ResumptionStore
	// Params are the local session parameters sent in Sigma2 and Sigma2_Resume.
	Params SessionParameters
	// Timeout bounds one attempt; 0 means DefaultCASEResponderTimeout.
	Timeout time.Duration
	// OnEstablished gets each new CASE session.
	OnEstablished func(Established)
	// OnFailure is told about each failed attempt.
	OnFailure func(error)

	fault faultHook
}

// CASEResponder accepts CASE (4.14.2) one attempt at a time; a Sigma1 during an attempt gets
// BUSY (4.11.1.5), as CHIP's CASEServer.
type CASEResponder struct {
	cfg     CASEResponderConfig
	attempt *caseResponderAttempt
	seen    [replayMemory][RandomSize]byte
	nseen   int
	closed  bool
	unhook  func()
}

// NewCASEResponder starts taking Sigma1 from cfg.Dispatcher.
func NewCASEResponder(cfg CASEResponderConfig) (*CASEResponder, error) {
	if cfg.Sessions == nil || cfg.Dispatcher == nil || cfg.Clock == nil || cfg.Fabrics == nil {
		return nil, errors.New("securechannel: Sessions, Dispatcher, Clock and Fabrics are required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultCASEResponderTimeout
	}
	r := &CASEResponder{cfg: cfg}
	cfg.Dispatcher.Handle(OpSigma1, r.handle)
	// RemoveFabric (11.18.6.12): the fabric's sessions and resumption records go with it.
	r.unhook = cfg.Fabrics.OnRemove(func(f *fabric.Fabric) {
		if a := r.attempt; a != nil && a.fabric == f {
			a.fail(ErrWrongFabric)
		}
		cfg.Sessions.CloseFabric(f.Index())
		if cfg.Resumption != nil {
			_ = cfg.Resumption.DeleteFabric(f.Index())
		}
	})
	return r, nil
}

// Close stops taking Sigma1 and aborts an attempt in progress.
func (r *CASEResponder) Close() {
	if r.attempt != nil {
		r.attempt.abort()
	}
	r.closed = true
	r.cfg.Dispatcher.Handle(OpSigma1, nil)
	r.unhook()
}

// replayed reports a Sigma1 initiatorRandom seen before and remembers it.
func (r *CASEResponder) replayed(random []byte) bool {
	for i := range min(r.nseen, replayMemory) {
		if bytes.Equal(r.seen[i][:], random) {
			return true
		}
	}
	copy(r.seen[r.nseen%replayMemory][:], random)
	r.nseen++
	return false
}

func (r *CASEResponder) handle(e *exchange.Exchange, _ *message.ProtocolHeader, payload []byte) exchange.Delegate {
	u, ok := e.Session().(*session.Unsecured)
	if r.closed || !ok {
		return nil
	}
	if r.attempt != nil {
		// 4.11.1.5: busy until the current attempt ends; R flag clear.
		_ = sendStatus(e, BusyReport(r.attempt.deadline.Sub(r.cfg.Clock.Now())), exchange.NoAckRequest)
		return nil
	}
	a := &caseResponderAttempt{r: r, ex: e, u: u}
	if err := a.handleSigma1(payload); err != nil {
		if a.started {
			a.fail(err)
			return nil
		}
		a.finish() // wipes a resumption record found before a replay or session ID check
		if r.cfg.OnFailure != nil {
			r.cfg.OnFailure(err)
		}
		return nil
	}
	return a
}

// caseResponderAttempt is one CASE exchange on the responder.
type caseResponderAttempt struct {
	r        *CASEResponder
	ex       *exchange.Exchange
	u        *session.Unsecured
	s        *session.Secure
	started  bool
	done     bool
	next     uint8 // OpSigma3, or OpStatusReport after Sigma2_Resume
	deadline time.Time
	timer    *timer

	fabric     *fabric.Fabric
	m1         Sigma1
	msg1, msg2 []byte
	ipk        []byte
	secret     []byte
	ephPub     []byte
	resumption []byte // the new resumption ID
	resumed    *ResumptionRecord
	peer       SessionParameters
	params     exchange.SessionParams
}

// report sends a Secure Channel failure report, best effort (4.14.2.3).
func (a *caseResponderAttempt) report(code uint16) {
	_ = sendStatus(a.ex, secureChannelReport(code), 0)
}

func (a *caseResponderAttempt) handleSigma1(payload []byte) error {
	r := a.r
	m, err := DecodeSigma1(payload)
	if err != nil {
		a.report(CodeInvalidParameter)
		return err
	}
	a.m1, a.msg1 = m, bytes.Clone(payload)
	if m.Resumption() && r.cfg.Resumption != nil {
		if rec, err := r.cfg.Resumption.FindByID(m.ResumptionID); err == nil {
			f := r.cfg.Fabrics.Get(rec.FabricIndex)
			if rec.boundTo(f) && checkResumeMIC(m.InitiatorResumeMIC, rec.SharedSecret, m.InitiatorRandom, m.ResumptionID, infoS1RK, nonceResume1) {
				a.fabric, a.resumed = f, &rec
				return a.sendSigma2Resume()
			}
			rec.Wipe()
		}
		// 4.14.2.3 Validate Sigma1 with Resumption step 4: continue as without resumption.
	}
	f, ipk := r.cfg.Fabrics.MatchDestination(m.DestinationID, m.InitiatorRandom)
	if f == nil {
		a.report(CodeNoSharedTrustRoots)
		return ErrNoSharedRoot
	}
	a.fabric, a.ipk = f, ipk
	return a.sendSigma2()
}

// begin holds the responder for this attempt and allocates the session.
func (a *caseResponderAttempt) begin() error {
	r := a.r
	if r.replayed(a.m1.InitiatorRandom) {
		a.report(CodeInvalidParameter)
		return ErrReplay
	}
	if a.m1.InitiatorSessionID == 0 {
		a.report(CodeInvalidParameter)
		return ErrInvalidParameter
	}
	a.started = true
	r.attempt = a
	a.u.Retain()
	a.deadline = r.cfg.Clock.Now().Add(r.cfg.Timeout)
	a.timer = startTimer(r.cfg.Clock, r.cfg.Post, r.cfg.Timeout, func() {
		if !a.done {
			a.fail(ErrTimeout)
		}
	})
	// Absent parameters take their defaults; a rejected Sigma1 never sets them (CHIP).
	a.peer = a.m1.SessionParams.Or(SessionParameters{})
	a.params = a.peer.MRP()
	if a.m1.SessionParams.Present() {
		a.u.SetPeerParams(a.params)
	}
	var err error
	if a.s, err = r.cfg.Sessions.Allocate(session.CASE); err != nil {
		_ = sendStatus(a.ex, BusyReport(time.Second), exchange.NoAckRequest)
		return err
	}
	return nil
}

func (a *caseResponderAttempt) sendSigma2() error {
	r := a.r
	if err := a.begin(); err != nil {
		return err
	}
	f := a.fabric
	eph, err := mcrypto.GenerateKey()
	if err != nil {
		return err
	}
	if a.secret, err = eph.ECDH(a.m1.InitiatorEphPubKey); err != nil {
		a.report(CodeInvalidParameter)
		return fmt.Errorf("%w: initiator ephemeral key: %w", ErrInvalidParameter, err)
	}
	a.ephPub = eph.PublicKey()
	random, err := mcrypto.DRBG(RandomSize)
	if err != nil {
		return err
	}
	if a.resumption, err = mcrypto.DRBG(ResumptionIDSize); err != nil {
		return err
	}
	noc, icac := f.NOC(), f.ICAC()
	tbs, err := encodeTBS(noc, icac, a.ephPub, a.m1.InitiatorEphPubKey)
	if err != nil {
		return err
	}
	sig, err := f.Sign(tbs)
	if err != nil {
		return err
	}
	r.cfg.fault.bytes(faultSigma2NOC, noc)
	r.cfg.fault.bytes(faultSigma2Signature, sig)
	tbe, err := (&TBEData{NOC: noc, ICAC: icac, Signature: sig, ResumptionID: a.resumption}).Encode()
	if err != nil {
		return err
	}
	s2k, err := sigmaKey(a.secret, concat(a.ipk, random, a.ephPub, transcript(a.msg1)), infoS2K)
	if err != nil {
		return err
	}
	enc, err := sealWith(s2k, nonceTBE2, tbe) //nolint:gosec // fixed nonce of 4.14.2.3; the key is used once
	clear(s2k)
	if err != nil {
		return err
	}
	r.cfg.fault.bytes(faultTBE2Encrypted, enc)
	if a.msg2, err = (&Sigma2{ResponderRandom: random, ResponderSessionID: a.s.LocalSessionID(), ResponderEphPubKey: a.ephPub,
		Encrypted2: enc, SessionParams: dm.Some(r.cfg.Params)}).Encode(); err != nil {
		return err
	}
	if err := send(a.ex, OpSigma2, a.msg2, 0); err != nil {
		return err
	}
	a.next = OpSigma3
	return nil
}

func (a *caseResponderAttempt) sendSigma2Resume() error {
	r := a.r
	if err := a.begin(); err != nil {
		return err
	}
	var err error
	if a.resumption, err = mcrypto.DRBG(ResumptionIDSize); err != nil {
		return err
	}
	mic, err := resumeMIC(a.resumed.SharedSecret, a.m1.InitiatorRandom, a.resumption, infoS2RK, nonceResume2) //nolint:gosec // fixed nonce of 4.14.2.3; the key is used once
	if err != nil {
		return err
	}
	r.cfg.fault.bytes(faultSigma2ResumeMIC, mic)
	b, err := (&Sigma2Resume{ResumptionID: a.resumption, Sigma2ResumeMIC: mic, ResponderSessionID: a.s.LocalSessionID(),
		SessionParams: dm.Some(r.cfg.Params)}).Encode()
	if err != nil {
		return err
	}
	if err := send(a.ex, OpSigma2Resume, b, 0); err != nil {
		return err
	}
	a.next = OpStatusReport
	return nil
}

func (a *caseResponderAttempt) OnMessage(_ *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	if a.done {
		return
	}
	var err error
	switch {
	case h.Opcode == OpStatusReport && a.next == OpStatusReport:
		err = a.sigmaFinished(payload)
	case h.Opcode == OpStatusReport:
		err = ErrUnexpectedMessage
		if s, derr := DecodeStatusReport(payload); derr == nil {
			if isSigmaFinished(s) {
				return // 4.14.2.3 SigmaFinished: ignored when unexpected
			}
			err = &StatusError{Report: s}
		}
	case h.Opcode == OpSigma3 && a.next == OpSigma3:
		err = a.sigma3(payload)
	default:
		err = ErrUnexpectedMessage
	}
	if err != nil {
		a.fail(err)
	}
}

func (a *caseResponderAttempt) OnDeliveryFailed(*exchange.Exchange, error) {
	if !a.done && a.s != nil && !a.s.Active() {
		a.fail(exchange.ErrDeliveryFailed)
	}
}

func (a *caseResponderAttempt) sigma3(payload []byte) error {
	r := a.r
	m, err := DecodeSigma3(payload)
	if err != nil {
		a.report(CodeInvalidParameter)
		return err
	}
	s3k, err := sigmaKey(a.secret, concat(a.ipk, transcript(a.msg1, a.msg2)), infoS3K)
	if err != nil {
		return err
	}
	plain, err := openWith(s3k, nonceTBE3, m.Encrypted3)
	clear(s3k)
	if err != nil {
		a.report(CodeInvalidParameter)
		return err
	}
	tbe, err := DecodeTBEData3(plain)
	if err != nil {
		a.report(CodeInvalidParameter)
		return err
	}
	op, err := r.cfg.Fabrics.VerifyPeer(a.fabric, tbe.NOC, tbe.ICAC)
	if err != nil {
		a.report(CodeInvalidParameter)
		return fmt.Errorf("%w: initiator chain: %w", ErrInvalidParameter, err)
	}
	if r.cfg.fault.id(faultSigma3InitiatorFabric, op.FabricID) != a.fabric.FabricID() {
		a.report(CodeInvalidParameter)
		return ErrWrongFabric
	}
	tbs, err := encodeTBS(tbe.NOC, tbe.ICAC, a.m1.InitiatorEphPubKey, a.ephPub)
	if err != nil {
		return err
	}
	if !mcrypto.Verify(op.PublicKey, tbs, tbe.Signature) {
		a.report(CodeInvalidParameter)
		return ErrSignature
	}
	keys, err := session.DeriveKeys(a.secret, concat(a.ipk, transcript(a.msg1, a.msg2, payload)), false)
	if err != nil {
		return err
	}
	// SigmaFinished; unlike the error reports, failing to send it fails the attempt.
	if err := sendStatus(a.ex, secureChannelReport(CodeSessionEstablishmentSuccess), 0); err != nil {
		keys.Wipe()
		return err
	}
	rec := ResumptionRecord{FabricIndex: a.fabric.Index(), RootPublicKey: a.fabric.RootPublicKey(), FabricID: a.fabric.FabricID(),
		PeerNodeID: op.NodeID, ResumptionID: a.resumption, SharedSecret: a.secret, PeerCATs: op.CATs}
	return a.establish(keys, rec, false)
}

func (a *caseResponderAttempt) sigmaFinished(payload []byte) error {
	s, err := DecodeStatusReport(payload)
	if err != nil {
		return err
	}
	if !isSigmaFinished(s) {
		return &StatusError{Report: s}
	}
	old := a.resumed
	// CHIP derives the resumed keys with the resumption ID of Sigma1; see CONFORMANCE.md.
	keys, err := session.DeriveKeys(old.SharedSecret, concat(a.m1.InitiatorRandom, a.m1.ResumptionID), true)
	if err != nil {
		return err
	}
	rec := ResumptionRecord{FabricIndex: old.FabricIndex, RootPublicKey: old.RootPublicKey, FabricID: old.FabricID,
		PeerNodeID: old.PeerNodeID, ResumptionID: a.resumption, SharedSecret: old.SharedSecret, PeerCATs: old.PeerCATs}
	return a.establish(keys, rec, true)
}

func isSigmaFinished(s StatusReport) bool {
	return s.General == Success && s.Protocol == message.ProtocolSecureChannel && s.Code == CodeSessionEstablishmentSuccess
}

// establish activates the session, records it for resumption and reports it.
func (a *caseResponderAttempt) establish(keys session.Keys, rec ResumptionRecord, resumed bool) error {
	r := a.r
	if err := a.s.Activate(session.Activation{PeerSessionID: a.m1.InitiatorSessionID, Peer: a.u.Peer(), Keys: keys,
		PeerParams: a.params, LocalNode: a.fabric.NodeID(), PeerNode: rec.PeerNodeID, FabricIndex: a.fabric.Index(),
		PeerCATs: rec.PeerCATs}); err != nil {
		return err
	}
	if r.cfg.Resumption != nil {
		_ = r.cfg.Resumption.Save(rec) // a session that cannot be resumed is still a session
	}
	a.finish()
	a.ex.Close()
	if r.cfg.OnEstablished != nil {
		r.cfg.OnEstablished(Established{Session: a.s, PeerParams: a.peer, Resumed: resumed})
	}
	return nil
}

// finish releases the attempt and wipes its secrets.
func (a *caseResponderAttempt) finish() {
	if a.started && !a.done {
		a.u.Release()
	}
	a.done = true
	a.timer.stop()
	if a.r.attempt == a {
		a.r.attempt = nil
	}
	clear(a.secret)
	clear(a.ipk)
	if a.resumed != nil {
		a.resumed.Wipe()
	}
}

func (a *caseResponderAttempt) abort() {
	a.finish()
	if a.s != nil && !a.s.Active() {
		a.s.Close()
	}
	a.ex.Close()
}

func (a *caseResponderAttempt) fail(err error) {
	a.abort()
	if a.r.cfg.OnFailure != nil {
		a.r.cfg.OnFailure(err)
	}
}

// CASEInitiatorConfig configures the initiator side of CASE (a controller, or tests).
type CASEInitiatorConfig struct {
	Sessions  *session.Manager
	Exchanges *exchange.Manager
	Clock     clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post        func(func())
	Peer        netip.AddrPort
	Fabrics     *fabric.Table
	FabricIndex uint8
	PeerNodeID  uint64
	// Resumption, when set, is tried first and records the new session (4.14.2.2).
	Resumption ResumptionStore
	// Params are the local session parameters sent in Sigma1.
	Params SessionParameters
	// Timeout bounds each wait for the peer; 0 means DefaultInitiatorTimeout.
	Timeout time.Duration
	// Done gets the established session or the error, once.
	Done func(Established, error)

	fault faultHook
}

// CASEInitiator runs CASE towards a peer (4.14.2).
type CASEInitiator struct {
	cfg      CASEInitiatorConfig
	fabric   *fabric.Fabric
	u        *session.Unsecured
	s        *session.Secure
	ex       *exchange.Exchange
	eph      *mcrypto.PrivateKey
	random   []byte
	ipk      []byte
	msg1     []byte
	resumed  *ResumptionRecord // the record Sigma1 tried to resume
	secret   []byte
	newID    []byte
	peerID   uint16
	peerCATs []uint32
	peer     SessionParameters
	params   exchange.SessionParams
	keys     session.Keys
	next     uint8
	viaResum bool
	timer    *timer
	finished bool
}

// EstablishCASE starts CASE with the peer by sending Sigma1.
func EstablishCASE(cfg CASEInitiatorConfig) (*CASEInitiator, error) {
	if cfg.Sessions == nil || cfg.Exchanges == nil || cfg.Clock == nil || cfg.Fabrics == nil || cfg.Done == nil {
		return nil, errors.New("securechannel: Sessions, Exchanges, Clock, Fabrics and Done are required")
	}
	f := cfg.Fabrics.Get(cfg.FabricIndex)
	if f == nil {
		return nil, fmt.Errorf("%w: no fabric %d", ErrInvalidParameter, cfg.FabricIndex)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultInitiatorTimeout
	}
	i := &CASEInitiator{cfg: cfg, fabric: f, next: OpSigma2}
	if err := i.start(); err != nil {
		i.release()
		if i.u != nil {
			i.u.Close()
		}
		return nil, err
	}
	i.arm()
	return i, nil
}

func (i *CASEInitiator) start() error {
	cfg, f := &i.cfg, i.fabric
	var err error
	if i.ipk, err = f.IPK(); err != nil {
		return err
	}
	if i.u, err = cfg.Sessions.NewUnsecured(cfg.Peer); err != nil {
		return err
	}
	i.u.Retain()
	if i.s, err = cfg.Sessions.Allocate(session.CASE); err != nil {
		return err
	}
	if i.ex, err = cfg.Exchanges.NewExchange(i.u, i); err != nil {
		return err
	}
	if i.eph, err = mcrypto.GenerateKey(); err != nil {
		return err
	}
	if i.random, err = mcrypto.DRBG(RandomSize); err != nil {
		return err
	}
	dest := fabric.DestinationID(i.ipk, i.random, f.RootPublicKey(), f.FabricID(), cfg.PeerNodeID)
	cfg.fault.bytes(faultDestinationID, dest)
	m := Sigma1{InitiatorRandom: i.random, InitiatorSessionID: i.s.LocalSessionID(), DestinationID: dest,
		InitiatorEphPubKey: i.eph.PublicKey(), SessionParams: dm.Some(cfg.Params)}
	if cfg.Resumption != nil {
		if rec, err := cfg.Resumption.FindByPeer(cfg.FabricIndex, cfg.PeerNodeID); err == nil && !rec.boundTo(f) {
			rec.Wipe() // left by a fabric that had this index before
		} else if err == nil {
			mic, err := resumeMIC(rec.SharedSecret, i.random, rec.ResumptionID, infoS1RK, nonceResume1) //nolint:gosec // fixed nonce of 4.14.2.3; the key is used once
			if err != nil {
				rec.Wipe()
				return err
			}
			m.ResumptionID, m.InitiatorResumeMIC, i.resumed = rec.ResumptionID, mic, &rec
		}
	}
	if i.msg1, err = m.Encode(); err != nil {
		return err
	}
	return send(i.ex, OpSigma1, i.msg1, 0)
}

// Cancel aborts the handshake; Done gets ErrCanceled.
func (i *CASEInitiator) Cancel() { i.fail(ErrCanceled, false) }

func (i *CASEInitiator) arm() {
	i.timer.stop()
	i.timer = startTimer(i.cfg.Clock, i.cfg.Post, i.cfg.Timeout, func() {
		if !i.finished {
			i.fail(ErrTimeout, false)
		}
	})
}

// release drops the attempt's state and wipes its secrets.
func (i *CASEInitiator) release() {
	if i.u != nil {
		i.u.Release()
	}
	i.timer.stop()
	i.keys.Wipe()
	clear(i.secret)
	clear(i.ipk)
	if i.resumed != nil {
		i.resumed.Wipe()
	}
	i.eph = nil
	if i.ex != nil {
		i.ex.Close()
	}
	if i.s != nil && !i.s.Active() {
		i.s.Close()
	}
}

func (i *CASEInitiator) fail(err error, report bool) {
	if i.finished {
		return
	}
	if report {
		_ = sendStatus(i.ex, secureChannelReport(CodeInvalidParameter), 0)
	}
	i.finished = true
	i.release()
	i.cfg.Done(Established{}, err)
}

func (i *CASEInitiator) OnDeliveryFailed(*exchange.Exchange, error) {
	i.fail(exchange.ErrDeliveryFailed, false)
}

func (i *CASEInitiator) OnMessage(_ *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	if i.finished {
		return
	}
	var err error
	report := false
	switch {
	case h.Opcode == OpStatusReport:
		i.statusReport(payload)
		return
	case h.Opcode == OpSigma2 && i.next == OpSigma2:
		report, err = i.sigma2(payload)
	case h.Opcode == OpSigma2Resume && i.next == OpSigma2 && i.resumed != nil:
		report, err = i.sigma2Resume(payload)
		if err == nil {
			return
		}
	default:
		err = ErrUnexpectedMessage
	}
	if err != nil {
		i.fail(err, report)
		return
	}
	i.arm()
}

func (i *CASEInitiator) sigma2(payload []byte) (bool, error) {
	cfg, f := &i.cfg, i.fabric
	m, err := DecodeSigma2(payload)
	if err != nil {
		return true, err
	}
	if i.secret, err = i.eph.ECDH(m.ResponderEphPubKey); err != nil {
		return true, fmt.Errorf("%w: responder ephemeral key: %w", ErrInvalidParameter, err)
	}
	s2k, err := sigmaKey(i.secret, concat(i.ipk, m.ResponderRandom, m.ResponderEphPubKey, transcript(i.msg1)), infoS2K)
	if err != nil {
		return false, err
	}
	plain, err := openWith(s2k, nonceTBE2, m.Encrypted2)
	clear(s2k)
	if err != nil {
		return true, err
	}
	tbe, err := DecodeTBEData2(plain)
	if err != nil {
		return true, err
	}
	op, err := cfg.Fabrics.VerifyPeer(f, tbe.NOC, tbe.ICAC)
	if err != nil {
		return true, fmt.Errorf("%w: responder chain: %w", ErrInvalidParameter, err)
	}
	if cfg.fault.id(faultSigma2ResponderFabric, op.FabricID) != f.FabricID() {
		return true, ErrWrongFabric
	}
	if cfg.fault.id(faultSigma2ResponderNode, op.NodeID) != cfg.PeerNodeID {
		return true, ErrWrongPeerNode
	}
	tbs, err := encodeTBS(tbe.NOC, tbe.ICAC, m.ResponderEphPubKey, i.eph.PublicKey())
	if err != nil {
		return false, err
	}
	if !mcrypto.Verify(op.PublicKey, tbs, tbe.Signature) {
		return true, ErrSignature
	}
	i.newID, i.peerID, i.peerCATs = tbe.ResumptionID, m.ResponderSessionID, op.CATs
	if m.ResponderSessionID == 0 {
		return true, ErrInvalidParameter
	}
	i.setPeerParams(m.SessionParams)

	noc, icac := f.NOC(), f.ICAC()
	cfg.fault.bytes(faultSigma3NOC, noc)
	tbs3, err := encodeTBS(noc, icac, i.eph.PublicKey(), m.ResponderEphPubKey)
	if err != nil {
		return false, err
	}
	sig, err := f.Sign(tbs3)
	if err != nil {
		return false, err
	}
	cfg.fault.bytes(faultSigma3Signature, sig)
	tbe3, err := (&TBEData{NOC: noc, ICAC: icac, Signature: sig}).Encode()
	if err != nil {
		return false, err
	}
	s3k, err := sigmaKey(i.secret, concat(i.ipk, transcript(i.msg1, payload)), infoS3K)
	if err != nil {
		return false, err
	}
	enc, err := sealWith(s3k, nonceTBE3, tbe3) //nolint:gosec // fixed nonce of 4.14.2.3; the key is used once
	clear(s3k)
	if err != nil {
		return false, err
	}
	cfg.fault.bytes(faultTBE3Encrypted, enc)
	msg3, err := (&Sigma3{Encrypted3: enc}).Encode()
	if err != nil {
		return false, err
	}
	if i.keys, err = session.DeriveKeys(i.secret, concat(i.ipk, transcript(i.msg1, payload, msg3)), false); err != nil {
		return false, err
	}
	if err := send(i.ex, OpSigma3, msg3, 0); err != nil {
		return false, err
	}
	i.next = OpStatusReport
	return false, nil
}

func (i *CASEInitiator) setPeerParams(p dm.Optional[SessionParameters]) {
	i.peer = p.Or(SessionParameters{})
	i.params = i.peer.MRP()
	if p.Present() {
		i.u.SetPeerParams(i.params)
	}
}

// sigma2Resume validates Sigma2_Resume and finishes the resumed session (4.14.2.3).
func (i *CASEInitiator) sigma2Resume(payload []byte) (bool, error) {
	m, err := DecodeSigma2Resume(payload)
	if err != nil {
		return true, err
	}
	old := i.resumed
	if !checkResumeMIC(m.Sigma2ResumeMIC, old.SharedSecret, i.random, m.ResumptionID, infoS2RK, nonceResume2) {
		return true, ErrResumeMIC
	}
	if m.ResponderSessionID == 0 {
		return true, ErrInvalidParameter
	}
	i.peerID, i.newID, i.peerCATs, i.viaResum = m.ResponderSessionID, m.ResumptionID, old.PeerCATs, true
	i.setPeerParams(m.SessionParams)
	// The resumed keys use the resumption ID of Sigma1, as CHIP; see CONFORMANCE.md.
	if i.keys, err = session.DeriveKeys(old.SharedSecret, concat(i.random, old.ResumptionID), true); err != nil {
		return false, err
	}
	// SigmaFinished; failing to send it fails the handshake (no session, nothing saved).
	if err := sendStatus(i.ex, secureChannelReport(CodeSessionEstablishmentSuccess), 0); err != nil {
		return false, err
	}
	i.secret = bytes.Clone(old.SharedSecret)
	i.establish()
	return false, nil
}

// statusReport handles SigmaFinished or a failure report.
func (i *CASEInitiator) statusReport(payload []byte) {
	s, err := DecodeStatusReport(payload)
	if err != nil {
		i.fail(err, false)
		return
	}
	switch {
	case !isSigmaFinished(s):
		i.fail(&StatusError{Report: s}, false)
	case i.next == OpStatusReport:
		i.establish()
	}
	// 4.14.2.3 SigmaFinished: ignored when unexpected.
}

// establish activates the session, records it for resumption and reports it.
func (i *CASEInitiator) establish() {
	cfg := &i.cfg
	err := i.s.Activate(session.Activation{Initiator: true, PeerSessionID: i.peerID, Peer: i.u.Peer(), Keys: i.keys,
		PeerParams: i.params, LocalNode: i.fabric.NodeID(), PeerNode: cfg.PeerNodeID, FabricIndex: i.fabric.Index(),
		PeerCATs: i.peerCATs})
	if err != nil {
		i.fail(err, false)
		return
	}
	if cfg.Resumption != nil {
		_ = cfg.Resumption.Save(ResumptionRecord{FabricIndex: i.fabric.Index(), RootPublicKey: i.fabric.RootPublicKey(),
			FabricID: i.fabric.FabricID(), PeerNodeID: cfg.PeerNodeID,
			ResumptionID: i.newID, SharedSecret: i.secret, PeerCATs: i.peerCATs})
	}
	i.finished = true
	i.release()
	if !i.viaResum {
		i.u.Close() // after Sigma2_Resume our SigmaFinished may still be retransmitted on it
	}
	cfg.Done(Established{Session: i.s, PeerParams: i.peer, Resumed: i.viaResum}, nil)
}

package securechannel

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Errors of a PASE attempt.
var (
	ErrTimeout           = errors.New("securechannel: PASE timed out")
	ErrUnexpectedMessage = errors.New("securechannel: unexpected message")
	ErrInvalidParameter  = errors.New("securechannel: invalid parameter")
	ErrCanceled          = errors.New("securechannel: PASE canceled")
	ErrExhausted         = errors.New("securechannel: too many failed PASE attempts")
)

// Defaults for the PASE configurations.
const (
	// DefaultMaxFailures is the 20 failed attempts after which a commissionee
	// leaves commissioning mode (5.5.1, 5.5 CM100).
	DefaultMaxFailures = 20
	// DefaultResponderTimeout bounds one attempt on the commissionee, as
	// CHIP's kPASESessionEstablishmentTimeout (CommissioningWindowManager.cpp:234).
	DefaultResponderTimeout = 60 * time.Second
	// DefaultInitiatorTimeout bounds each wait for a response on the commissioner,
	// CHIP's kExpectedHighProcessingTime (PASESession.cpp:115).
	DefaultInitiatorTimeout = 30 * time.Second
)

// Established is the result of a session establishment.
type Established struct {
	Session    *session.Secure
	PeerParams SessionParameters // as the peer sent them; absent fields stay absent
	Resumed    bool              // CASE only: established by resumption (4.14.2.2)
}

// PasscodeVerifier is what a commissionee keeps for one passcode: w0 and L of
// Crypto_PAKEValues_Responder (3.10) with the PBKDF parameters that made them.
type PasscodeVerifier struct {
	W0, L      []byte
	Iterations uint32
	Salt       []byte
}

// NewPasscodeVerifier computes the verifier of a passcode (3.9, 3.10).
func NewPasscodeVerifier(passcode, iterations uint32, salt []byte) (PasscodeVerifier, error) {
	w0, l, err := mcrypto.PAKEVerifier(passcode, salt, int(iterations))
	if err != nil {
		return PasscodeVerifier{}, err
	}
	return PasscodeVerifier{W0: w0, L: l, Iterations: iterations, Salt: bytes.Clone(salt)}, nil
}

func (v *PasscodeVerifier) valid() bool {
	return len(v.W0) == mcrypto.GroupSize && mcrypto.ValidatePublicKey(v.L) == nil &&
		validPBKDF(v.Iterations, v.Salt)
}

// validPBKDF checks the Crypto_PBKDFParameterSet ranges (3.9; 5.5 CM99).
func validPBKDF(iterations uint32, salt []byte) bool {
	return iterations >= mcrypto.PBKDFIterationsMin && iterations <= mcrypto.PBKDFIterationsMax &&
		len(salt) >= MinSaltSize && len(salt) <= MaxSaltSize
}

// timer runs f on the node loop after d.
type timer struct {
	t clock.Timer
}

func startTimer(c clock.Clock, post func(func()), d time.Duration, f func()) *timer {
	if post == nil {
		post = func(g func()) { g() }
	}
	return &timer{t: c.AfterFunc(d, func() { post(f) })}
}

func (t *timer) stop() {
	if t != nil && t.t != nil {
		t.t.Stop()
	}
}

// send encodes and sends a Secure Channel message on e.
func send(e *exchange.Exchange, op uint8, payload []byte, flags exchange.SendFlags) error {
	return e.Send(message.ProtocolSecureChannel, op, payload, flags)
}

func sendStatus(e *exchange.Exchange, s StatusReport, flags exchange.SendFlags) error {
	return send(e, OpStatusReport, s.Append(nil), flags)
}

// ResponderConfig configures the commissionee side of PASE.
type ResponderConfig struct {
	Sessions   *session.Manager
	Dispatcher *Dispatcher
	Clock      clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post     func(func())
	Verifier PasscodeVerifier
	// Params are the local session parameters sent in PBKDFParamResponse.
	Params SessionParameters
	// MaxFailures ends commissioning after that many failed attempts; 0 means 20.
	MaxFailures int
	// Timeout bounds one attempt; 0 means DefaultResponderTimeout.
	Timeout time.Duration
	// OnEstablished gets the new PASE session; the responder then stops taking PBKDFParamRequest.
	OnEstablished func(Established)
	// OnFailure is told about each failed attempt.
	OnFailure func(error)
	// OnExhausted is called once MaxFailures attempts failed; the responder has stopped.
	OnExhausted func()
}

// Responder accepts PASE on a commissionee (4.14.1), one attempt at a time.
// It counts failures only for itself: a node that opens a new Responder in the
// same commissioning window must add Failures of the old one and stop at 20
// (5.5.1), or the limit resets. After success it removes only its own route
// (PBKDFParamRequest) from the Dispatcher, so CASE and CloseSession keep working.
type Responder struct {
	cfg      ResponderConfig
	attempt  *responderAttempt
	failures int
	stopped  bool
}

// NewResponder starts taking PBKDFParamRequest from cfg.Dispatcher until it stops.
func NewResponder(cfg ResponderConfig) (*Responder, error) {
	if cfg.Sessions == nil || cfg.Dispatcher == nil || cfg.Clock == nil {
		return nil, errors.New("securechannel: Sessions, Dispatcher and Clock are required")
	}
	if !cfg.Verifier.valid() {
		return nil, ErrInvalidParameter
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultMaxFailures
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultResponderTimeout
	}
	r := &Responder{cfg: cfg}
	cfg.Dispatcher.Handle(OpPBKDFParamRequest, r.handle)
	return r, nil
}

// Failures returns the number of failed attempts so far.
func (r *Responder) Failures() int { return r.failures }

// Close stops listening and aborts an attempt in progress (not counted as failed).
func (r *Responder) Close() {
	if r.attempt != nil {
		r.attempt.abort()
	}
	r.stop()
}

func (r *Responder) stop() {
	if !r.stopped {
		r.stopped = true
		r.cfg.Dispatcher.Handle(OpPBKDFParamRequest, nil)
	}
}

func (r *Responder) handle(e *exchange.Exchange, h *message.ProtocolHeader, payload []byte) exchange.Delegate {
	if r.stopped {
		return nil
	}
	a := &responderAttempt{r: r, ex: e, next: OpPBKDFParamRequest}
	a.OnMessage(e, h, payload)
	if a.done {
		return nil
	}
	return a
}

// responderAttempt is one PASE exchange on the commissionee.
type responderAttempt struct {
	r        *Responder
	ex       *exchange.Exchange
	u        *session.Unsecured
	s        *session.Secure
	next     uint8 // expected opcode
	req      PBKDFParamRequest
	peer     SessionParameters
	params   exchange.SessionParams
	verifier *mcrypto.Verifier
	timer    *timer
	deadline time.Time
	done     bool
}

func (a *responderAttempt) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	if a.done {
		return
	}
	if a.next == OpPBKDFParamRequest {
		a.first(e, h, payload)
		return
	}
	var err error
	switch h.Opcode {
	case a.next:
		if a.next == OpPake1 {
			err = a.pake1(payload)
		} else {
			err = a.pake3(payload)
		}
	case OpStatusReport:
		err = ErrUnexpectedMessage
		if s, derr := DecodeStatusReport(payload); derr == nil {
			err = &StatusError{Report: s}
		}
	default:
		err = ErrUnexpectedMessage
	}
	if err != nil {
		a.fail(err)
	}
}

func (a *responderAttempt) OnDeliveryFailed(*exchange.Exchange, error) {
	if !a.done && a.s != nil && !a.s.Active() {
		a.fail(exchange.ErrDeliveryFailed)
	}
}

// first handles the unsolicited message that opened the exchange.
func (a *responderAttempt) first(e *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	r := a.r
	u, ok := e.Session().(*session.Unsecured)
	if h.Opcode != OpPBKDFParamRequest || !ok {
		// Not a PASE start (e.g. a stray status report): nothing to count.
		a.done = true
		e.Close()
		return
	}
	if r.attempt != nil {
		// 4.11.1.5: busy until the current attempt ends; R flag clear.
		_ = sendStatus(e, BusyReport(r.attempt.deadline.Sub(r.cfg.Clock.Now())), exchange.NoAckRequest)
		a.done = true
		e.Close()
		return
	}
	a.u = u
	a.u.Retain() // a forged flood must not evict the context of the attempt
	r.attempt = a
	a.deadline = r.cfg.Clock.Now().Add(r.cfg.Timeout)
	a.timer = startTimer(r.cfg.Clock, r.cfg.Post, r.cfg.Timeout, func() {
		if !a.done {
			a.fail(ErrTimeout)
		}
	})
	switch err := a.pbkdfParamRequest(payload); {
	case errors.Is(err, session.ErrTooManySessions):
		a.abort() // out of resources is not a failed attempt
	case err != nil:
		a.fail(err)
	}
}

func (a *responderAttempt) pbkdfParamRequest(payload []byte) error {
	r := a.r
	req, err := DecodePBKDFParamRequest(payload)
	if err != nil || req.PasscodeID != 0 || req.InitiatorSessionID == 0 {
		// 4.14.1.2 step 1: INVALID_PARAMETER for passcodeID != 0 (and bad requests, as CHIP).
		_ = sendStatus(a.ex, secureChannelReport(CodeInvalidParameter), 0)
		if err == nil {
			err = ErrInvalidParameter
		}
		return err
	}
	a.req = req
	// Absent parameters take their defaults, not a previous handshake's (CHIP PASESession.cpp:435).
	a.peer = req.SessionParams.Or(SessionParameters{})
	a.params = a.peer.MRP()
	a.u.SetPeerParams(a.params)
	if a.s, err = r.cfg.Sessions.Allocate(session.PASE); err != nil {
		_ = sendStatus(a.ex, BusyReport(time.Second), exchange.NoAckRequest)
		return err
	}
	rnd, err := mcrypto.DRBG(RandomSize)
	if err != nil {
		return err
	}
	resp := PBKDFParamResponse{
		InitiatorRandom:    req.InitiatorRandom,
		ResponderRandom:    rnd,
		ResponderSessionID: a.s.LocalSessionID(),
		SessionParams:      dm.Some(r.cfg.Params),
	}
	if !req.HasPBKDFParameters {
		resp.PBKDFParameters = dm.Some(PBKDFParameters{Iterations: r.cfg.Verifier.Iterations, Salt: r.cfg.Verifier.Salt})
	}
	respBytes, err := resp.Encode()
	if err != nil {
		return err
	}
	ctx := mcrypto.PAKEContext(payload, respBytes)
	if a.verifier, err = mcrypto.NewVerifier(ctx, r.cfg.Verifier.W0, r.cfg.Verifier.L); err != nil {
		return err
	}
	if err := send(a.ex, OpPBKDFParamResponse, respBytes, 0); err != nil {
		return err
	}
	a.next = OpPake1
	return nil
}

func (a *responderAttempt) pake1(payload []byte) error {
	m, err := DecodePake1(payload)
	if err != nil {
		_ = sendStatus(a.ex, secureChannelReport(CodeInvalidParameter), 0)
		return err
	}
	pB, cB, err := a.verifier.Respond(m.PA)
	if err != nil {
		_ = sendStatus(a.ex, secureChannelReport(CodeInvalidParameter), 0)
		return fmt.Errorf("%w: %w", ErrInvalidParameter, err)
	}
	b, err := (&Pake2{PB: pB, CB: cB}).Encode()
	if err != nil {
		return err
	}
	if err := send(a.ex, OpPake2, b, 0); err != nil {
		return err
	}
	a.next = OpPake3
	return nil
}

func (a *responderAttempt) pake3(payload []byte) error {
	r := a.r
	m, err := DecodePake3(payload)
	if err != nil {
		_ = sendStatus(a.ex, secureChannelReport(CodeInvalidParameter), 0)
		return err
	}
	ke, err := a.verifier.Finish(m.CA)
	if err != nil {
		// 4.14.1.2: cA does not verify.
		_ = sendStatus(a.ex, secureChannelReport(CodeInvalidParameter), 0)
		return fmt.Errorf("%w: %w", ErrInvalidParameter, err)
	}
	keys, err := session.DeriveKeys(ke, nil, false)
	clear(ke)
	if err != nil {
		return err
	}
	// PakeFinished; unlike the error reports, failing to send it fails the attempt.
	if err := sendStatus(a.ex, secureChannelReport(CodeSessionEstablishmentSuccess), 0); err != nil {
		keys.Wipe()
		return err
	}
	if err := a.s.Activate(session.Activation{PeerSessionID: a.req.InitiatorSessionID, Peer: a.u.Peer(),
		Keys: keys, PeerParams: a.params}); err != nil {
		return err
	}
	a.finish()
	a.ex.Close()
	r.stop()
	if r.cfg.OnEstablished != nil {
		r.cfg.OnEstablished(Established{Session: a.s, PeerParams: a.peer})
	}
	return nil
}

func (a *responderAttempt) finish() {
	if !a.done && a.u != nil {
		a.u.Release()
	}
	a.done = true
	a.timer.stop()
	if a.r.attempt == a {
		a.r.attempt = nil
	}
}

// abort ends the attempt without counting it.
func (a *responderAttempt) abort() {
	a.finish()
	if a.verifier != nil {
		a.verifier.Wipe()
		a.verifier = nil
	}
	if a.s != nil && !a.s.Active() {
		a.s.Close()
	}
	a.ex.Close()
}

// fail ends the attempt and counts it (5.5).
func (a *responderAttempt) fail(err error) {
	r := a.r
	a.abort()
	r.failures++
	if r.cfg.OnFailure != nil {
		r.cfg.OnFailure(err)
	}
	if r.failures >= r.cfg.MaxFailures && !r.stopped {
		r.stop()
		if r.cfg.OnExhausted != nil {
			r.cfg.OnExhausted()
		}
	}
}

// InitiatorConfig configures the commissioner side of PASE.
type InitiatorConfig struct {
	Sessions  *session.Manager
	Exchanges *exchange.Manager
	Clock     clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post     func(func())
	Peer     netip.AddrPort
	Passcode uint32
	// Params are the local session parameters sent in PBKDFParamRequest.
	Params SessionParameters
	// PBKDFParameters, when known (e.g. from an onboarding payload), are not asked for.
	PBKDFParameters dm.Optional[PBKDFParameters]
	// Timeout bounds each wait for the peer; 0 means DefaultInitiatorTimeout.
	Timeout time.Duration
	// Done gets the established session or the error, once.
	Done func(Established, error)
}

// Initiator runs PASE from a commissioner (4.14.1).
type Initiator struct {
	cfg      InitiatorConfig
	u        *session.Unsecured
	s        *session.Secure
	ex       *exchange.Exchange
	next     uint8
	req      []byte
	random   []byte
	peerID   uint16
	peer     SessionParameters
	params   exchange.SessionParams
	prover   *mcrypto.Prover
	keys     session.Keys
	timer    *timer
	finished bool
}

// Pair starts PASE with the peer by sending PBKDFParamRequest.
func Pair(cfg InitiatorConfig) (*Initiator, error) {
	if cfg.Sessions == nil || cfg.Exchanges == nil || cfg.Clock == nil || cfg.Done == nil {
		return nil, errors.New("securechannel: Sessions, Exchanges, Clock and Done are required")
	}
	if !mcrypto.ValidPasscode(cfg.Passcode) {
		return nil, ErrInvalidParameter
	}
	if p, ok := cfg.PBKDFParameters.Get(); ok && !validPBKDF(p.Iterations, p.Salt) {
		return nil, ErrInvalidParameter
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultInitiatorTimeout
	}
	i := &Initiator{cfg: cfg, next: OpPBKDFParamResponse}
	var err error
	if i.u, err = cfg.Sessions.NewUnsecured(cfg.Peer); err != nil {
		return nil, err
	}
	i.u.Retain()
	if i.s, err = cfg.Sessions.Allocate(session.PASE); err != nil {
		i.u.Close()
		return nil, err
	}
	if i.ex, err = cfg.Exchanges.NewExchange(i.u, i); err != nil {
		i.release()
		i.u.Close()
		return nil, err
	}
	if i.random, err = mcrypto.DRBG(RandomSize); err != nil {
		i.release()
		i.u.Close()
		return nil, err
	}
	req := PBKDFParamRequest{
		InitiatorRandom:    i.random,
		InitiatorSessionID: i.s.LocalSessionID(),
		HasPBKDFParameters: cfg.PBKDFParameters.Present(),
		SessionParams:      dm.Some(cfg.Params),
	}
	if i.req, err = req.Encode(); err == nil {
		err = send(i.ex, OpPBKDFParamRequest, i.req, 0)
	}
	if err != nil {
		i.release()
		i.u.Close()
		return nil, err
	}
	i.arm()
	return i, nil
}

// Cancel aborts the pairing; Done gets ErrCanceled.
func (i *Initiator) Cancel() { i.fail(ErrCanceled, false) }

func (i *Initiator) arm() {
	i.timer.stop()
	i.timer = startTimer(i.cfg.Clock, i.cfg.Post, i.cfg.Timeout, func() {
		if !i.finished {
			i.fail(ErrTimeout, false)
		}
	})
}

// release drops the attempt's state. The unsecured context stays while a
// last message may still be retransmitted on it; the table evicts it later.
func (i *Initiator) release() {
	i.u.Release()
	i.timer.stop()
	i.keys.Wipe()
	if i.prover != nil {
		i.prover.Wipe()
		i.prover = nil
	}
	if i.ex != nil {
		i.ex.Close()
	}
	if !i.s.Active() {
		i.s.Close()
	}
}

func (i *Initiator) fail(err error, report bool) {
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

func (i *Initiator) OnDeliveryFailed(*exchange.Exchange, error) {
	i.fail(exchange.ErrDeliveryFailed, false)
}

func (i *Initiator) OnMessage(_ *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	if i.finished {
		return
	}
	var err error
	report := false
	switch {
	case h.Opcode == OpStatusReport:
		i.statusReport(payload)
		return
	case h.Opcode != i.next:
		err = ErrUnexpectedMessage
	case h.Opcode == OpPBKDFParamResponse:
		report, err = i.pbkdfParamResponse(payload)
	case h.Opcode == OpPake2:
		report, err = i.pake2(payload)
	}
	if err != nil {
		i.fail(err, report)
		return
	}
	i.arm()
}

func (i *Initiator) pbkdfParamResponse(payload []byte) (bool, error) {
	m, err := DecodePBKDFParamResponse(payload)
	if err != nil {
		return true, err
	}
	if !bytes.Equal(m.InitiatorRandom, i.random) || m.ResponderSessionID == 0 {
		return true, ErrInvalidParameter
	}
	p, ok := i.cfg.PBKDFParameters.Get()
	if !ok {
		if p, ok = m.PBKDFParameters.Get(); !ok || !validPBKDF(p.Iterations, p.Salt) {
			// 5.5 CM99: the iteration count is bounds-checked.
			return true, ErrInvalidParameter
		}
	}
	i.peerID = m.ResponderSessionID
	i.peer = m.SessionParams.Or(SessionParameters{})
	i.params = i.peer.MRP()
	i.u.SetPeerParams(i.params)
	w0, w1, err := mcrypto.PAKEValues(i.cfg.Passcode, p.Salt, int(p.Iterations))
	if err != nil {
		return true, err
	}
	i.prover, err = mcrypto.NewProver(mcrypto.PAKEContext(i.req, payload), w0, w1)
	clear(w0)
	clear(w1)
	if err != nil {
		return true, err
	}
	pA, err := i.prover.PA()
	if err != nil {
		return true, err
	}
	b, err := (&Pake1{PA: pA}).Encode()
	if err != nil {
		return false, err
	}
	if err := send(i.ex, OpPake1, b, 0); err != nil {
		return false, err
	}
	i.next = OpPake2
	return false, nil
}

func (i *Initiator) pake2(payload []byte) (bool, error) {
	m, err := DecodePake2(payload)
	if err != nil {
		return true, err
	}
	cA, ke, err := i.prover.Finish(m.PB, m.CB)
	if err != nil {
		// 4.14.1.2: cB does not verify.
		return true, fmt.Errorf("%w: %w", ErrInvalidParameter, err)
	}
	i.keys, err = session.DeriveKeys(ke, nil, false)
	clear(ke)
	if err != nil {
		return false, err
	}
	b, err := (&Pake3{CA: cA}).Encode()
	if err != nil {
		return false, err
	}
	if err := send(i.ex, OpPake3, b, 0); err != nil {
		return false, err
	}
	i.next = OpStatusReport
	return false, nil
}

// statusReport handles PakeFinished or a failure report.
func (i *Initiator) statusReport(payload []byte) {
	s, err := DecodeStatusReport(payload)
	if err != nil {
		i.fail(err, false)
		return
	}
	if i.next != OpStatusReport || s.General != Success || s.Protocol != message.ProtocolSecureChannel ||
		s.Code != CodeSessionEstablishmentSuccess {
		i.fail(&StatusError{Report: s}, false)
		return
	}
	// 4.14.1.2: the session is usable once PakeFinished arrived.
	err = i.s.Activate(session.Activation{Initiator: true, PeerSessionID: i.peerID, Peer: i.u.Peer(),
		Keys: i.keys, PeerParams: i.params})
	if err != nil {
		i.fail(err, false)
		return
	}
	i.finished = true
	i.timer.stop()
	i.ex.Close()
	i.u.Release()
	i.u.Close()
	i.cfg.Done(Established{Session: i.s, PeerParams: i.peer}, nil)
}

package client

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Resubscription backoff of connectedhomeip (CHIPConfig.h CHIP_RESUBSCRIBE_*).
const (
	resubMaxFibonacciIndex = 14
	resubMultiplier        = 10 * time.Second
	resubMaxWait           = 5538 * time.Second
	resubMinPercent        = 30
)

// ResubscribeDelay is ReadClient::ComputeTimeTillNextSubscription (ReadClient.cpp:145):
// after retries failed attempts, a wait drawn from [30%, 100%) of Fibonacci(retries)·10 s,
// capped at 5538 s; the first retry is immediate. jitter is a uniform random uint32.
func ResubscribeDelay(retries int, jitter uint32) time.Duration {
	var maxWait time.Duration
	if retries <= resubMaxFibonacciIndex {
		maxWait = time.Duration(fibonacci(retries)) * resubMultiplier
	} else {
		maxWait = resubMaxWait
	}
	if maxWait == 0 {
		return 0
	}
	maxMs := uint32(maxWait / time.Millisecond)
	minMs := resubMinPercent * maxMs / 100
	return time.Duration(minMs+jitter%(maxMs-minMs)) * time.Millisecond
}

func fibonacci(n int) uint64 {
	a, b := uint64(0), uint64(1)
	for i := 0; i < n; i++ {
		a, b = b, a+b
	}
	return a
}

// LivenessTimeout is how long a subscription waits for the next report: the max interval
// plus the time the publisher's report and our answer may take (ReadClient.cpp:1048):
// a full MRP retransmission of a first message to an idle peer, 2 s of processing and one
// retransmission interval.
func LivenessTimeout(maxInterval time.Duration, peer exchange.SessionParams) time.Duration {
	const processing = 2 * time.Second
	var receipt time.Duration
	for n := 0; n < exchange.DefaultMaxTransmissions; n++ {
		receipt += exchange.Backoff(peer.IdleInterval, n, 0xFFFF)
	}
	return maxInterval + receipt + processing + exchange.Backoff(peer.ActiveInterval, 0, 0xFFFF)
}

// SubscribeParams configures a subscription.
type SubscribeParams struct {
	// Request: paths, filters and intervals. EventFilters are kept current on resubscription.
	Request im.SubscribeRequest
	// Session gets a session for each (re)subscription; called on the loop.
	Session func(done func(*session.Secure, error))
	// Defunct, when set, is told about a session that stopped answering.
	Defunct func(*session.Secure)
	// OnReport gets the priming report and each later one.
	OnReport func(Report)
	// OnEstablished is told about each (re)established subscription.
	OnEstablished func(id uint32, maxInterval time.Duration)
	// OnError is told about a lost subscription; retryIn < 0 means it is over.
	OnError func(err error, retryIn time.Duration)
	// Resubscribe after a failure, with ResubscribeDelay backoff.
	Resubscribe bool
	// Liveness overrides LivenessTimeout when not 0.
	Liveness time.Duration
}

type subState uint8

const (
	subConnecting subState = iota
	subPriming
	subActive
	subWaiting
	subClosed
)

// Subscription is a client subscription (8.5) that keeps itself alive.
type Subscription struct {
	e     *Engine
	p     SubscribeParams
	state subState

	sess         *session.Secure
	fabric       uint8
	peer         uint64
	id           uint32
	haveID       bool
	maxInterval  time.Duration
	retries      int
	nextEvent    uint64 // the lowest event number still wanted (EventMin)
	wantedEvents bool

	t        *txn      // the priming exchange
	asm      assembler // priming chunks
	cur      *exchange.Exchange
	curAsm   assembler // chunks of an unsolicited report
	liveness clock.Timer
	retry    clock.Timer
}

// Subscribe starts a subscription: a session, the SubscribeRequest, the priming reports and
// the SubscribeResponse, then reports until Close; with Resubscribe it starts over after a
// failure or a missed report.
func (e *Engine) Subscribe(p SubscribeParams) (*Subscription, error) {
	if e.closed {
		return nil, ErrClosed
	}
	if p.Session == nil {
		return nil, fmt.Errorf("client: Subscribe needs a Session")
	}
	s := &Subscription{e: e, p: p, wantedEvents: len(p.Request.EventRequests) > 0}
	for _, f := range p.Request.EventFilters {
		if f.EventMin > s.nextEvent {
			s.nextEvent = f.EventMin
		}
	}
	e.subs[s] = struct{}{}
	s.connect()
	return s, nil
}

// ID returns the current subscription ID and whether the subscription is active.
func (s *Subscription) ID() (uint32, bool) { return s.id, s.state == subActive }

// Close ends the subscription; the publisher learns it from our answer to its next report.
func (s *Subscription) Close() { s.stop(nil) }

func (s *Subscription) stop(err error) {
	if s.state == subClosed {
		return
	}
	s.state = subClosed
	s.stopTimers()
	if s.t != nil {
		s.t.cancel()
		s.t = nil
	}
	if s.cur != nil {
		s.cur.Close()
		s.cur = nil
	}
	delete(s.e.subs, s)
	if err != nil && s.p.OnError != nil {
		s.p.OnError(err, -1)
	}
}

func (s *Subscription) stopTimers() {
	if s.liveness != nil {
		s.liveness.Stop()
		s.liveness = nil
	}
	if s.retry != nil {
		s.retry.Stop()
		s.retry = nil
	}
}

func (s *Subscription) connect() {
	s.state = subConnecting
	s.p.Session(func(sess *session.Secure, err error) {
		if s.state != subConnecting {
			return
		}
		if err != nil {
			s.lost(fmt.Errorf("client: session: %w", err), nil)
			return
		}
		s.subscribe(sess)
	})
}

func (s *Subscription) subscribe(sess *session.Secure) {
	req := s.p.Request
	if s.wantedEvents && s.nextEvent > 0 {
		// Events already seen are not asked for again (ReadClient::GetMinEventNumber).
		req.EventFilters = []im.EventFilter{{EventMin: s.nextEvent}}
	}
	payload, err := req.Encode()
	if err != nil {
		s.stop(err)
		return
	}
	s.sess, s.fabric, s.peer = sess, sess.FabricIndex(), sess.PeerNode()
	s.haveID = false
	s.asm = assembler{}
	t, err := s.e.start(sess, s.priming, func(err error) {
		s.t = nil
		if err != nil && s.state == subPriming {
			var dead *session.Secure
			if Defunct(err) {
				dead = sess
			}
			s.lost(err, dead)
		}
	})
	if err != nil {
		s.lost(err, nil)
		return
	}
	s.t = t
	s.state = subPriming
	if err := t.send(im.OpSubscribeRequest, payload); err != nil {
		t.cancel()
		s.t = nil
		s.lost(err, nil)
	}
}

// priming handles the messages of the SubscribeRequest exchange (8.5.3).
func (s *Subscription) priming(op uint8, p []byte) {
	t := s.t
	switch op {
	case im.OpReportData:
		rd, err := im.DecodeReportData(p)
		if err != nil {
			t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
			return
		}
		id, ok := rd.SubscriptionID.Get()
		if !ok {
			t.fail(fmt.Errorf("%w: subscription report without an ID", ErrMalformed), rd.SuppressResponse)
			return
		}
		if s.haveID && id != s.id {
			t.status(im.InvalidSubscription)
			t.finish(fmt.Errorf("%w: subscription ID changed while priming", ErrMalformed))
			return
		}
		s.id, s.haveID = id, true
		if err := s.asm.add(&rd); err != nil {
			t.fail(err, rd.SuppressResponse)
			return
		}
		if !rd.SuppressResponse {
			t.status(im.Success)
		}
		if !rd.MoreChunked {
			rep, err := s.asm.finish()
			if err != nil {
				t.fail(err, true)
				return
			}
			s.deliver(rep)
		}
	case im.OpSubscribeResponse:
		sr, err := im.DecodeSubscribeResponse(p)
		if err != nil {
			t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
			return
		}
		if !s.haveID || sr.SubscriptionID != s.id {
			t.status(im.InvalidSubscription)
			t.finish(fmt.Errorf("%w: SubscribeResponse for another subscription", ErrMalformed))
			return
		}
		s.maxInterval = time.Duration(sr.MaxInterval) * time.Second
		s.t = nil
		s.state = subActive
		s.retries = 0
		t.finish(nil)
		s.e.logf("subscription %#x established, max interval %v", s.id, s.maxInterval)
		s.refresh()
		if s.p.OnEstablished != nil {
			s.p.OnEstablished(s.id, s.maxInterval)
		}
	case im.OpStatusResponse:
		t.fail(statusError(p), false)
	default:
		t.fail(fmt.Errorf("%w: opcode %#x while subscribing", ErrMalformed, op), false)
	}
}

func (s *Subscription) deliver(rep Report) {
	for _, ev := range rep.Events {
		if ev.Status == nil && ev.Number >= s.nextEvent {
			s.nextEvent = ev.Number + 1
		}
	}
	if s.p.OnReport != nil {
		s.p.OnReport(rep)
	}
}

// refresh restarts the liveness timer.
func (s *Subscription) refresh() {
	if s.liveness != nil {
		s.liveness.Stop()
	}
	d := s.p.Liveness
	if d == 0 {
		d = LivenessTimeout(s.maxInterval, s.sess.PeerParams())
	}
	s.liveness = s.e.after(d, func() {
		s.liveness = nil
		if s.state == subActive {
			// No report in time: the session may be dead too (ReadClient::OnLivenessTimeoutCallback).
			s.lost(fmt.Errorf("subscription %#x: %w (liveness)", s.id, ErrTimeout), s.sess)
		}
	})
}

// matches reports whether an unsolicited report with id on sess belongs here.
func (s *Subscription) matches(id uint32, sess *session.Secure) bool {
	return s.state == subActive && s.id == id && sess != nil && sess.FabricIndex() == s.fabric && sess.PeerNode() == s.peer
}

// onUnsolicited takes the first message of a report the publisher sent on a new exchange.
func (s *Subscription) onUnsolicited(ex *exchange.Exchange, rd *im.ReportData) {
	if s.cur != nil && s.cur != ex {
		s.cur.Close() // an unfinished report is superseded
	}
	s.cur, s.curAsm = ex, assembler{}
	if sess, ok := ex.Session().(*session.Secure); ok {
		s.sess = sess // the session the peer uses is known to work
	}
	s.chunk(ex, rd)
}

func (s *Subscription) onMessage(ex *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if s.state != subActive || ex != s.cur {
		sendStatus(ex, im.InvalidSubscription)
		ex.Close()
		return
	}
	if h.Protocol != message.ProtocolInteractionModel || h.Opcode != im.OpReportData {
		s.badReport(ex, fmt.Errorf("%w: opcode %#x in a report", ErrMalformed, h.Opcode), false)
		return
	}
	rd, err := im.DecodeReportData(p)
	if err != nil {
		s.badReport(ex, fmt.Errorf("%w: %w", ErrMalformed, err), false)
		return
	}
	if id, ok := rd.SubscriptionID.Get(); !ok || id != s.id {
		if !rd.SuppressResponse {
			sendStatus(ex, im.InvalidSubscription)
		}
		ex.Close()
		s.cur = nil
		s.lost(fmt.Errorf("%w: report for another subscription", ErrMalformed), nil)
		return
	}
	s.chunk(ex, &rd)
}

func (s *Subscription) chunk(ex *exchange.Exchange, rd *im.ReportData) {
	if err := s.curAsm.add(rd); err != nil {
		s.badReport(ex, err, rd.SuppressResponse)
		return
	}
	s.refresh()
	if !rd.SuppressResponse {
		sendStatus(ex, im.Success)
	}
	if rd.MoreChunked {
		return
	}
	ex.Close()
	s.cur = nil
	rep, err := s.curAsm.finish()
	if err != nil {
		s.lost(err, nil)
		return
	}
	if len(rep.Attributes) > 0 || len(rep.Events) > 0 {
		s.deliver(rep)
	}
}

// badReport answers INVALID_ACTION and drops the subscription (ReadClient::OnUnsolicitedReportData).
func (s *Subscription) badReport(ex *exchange.Exchange, err error, suppress bool) {
	if !suppress {
		sendStatus(ex, im.InvalidAction)
	}
	ex.Close()
	if s.cur == ex {
		s.cur = nil
	}
	s.lost(err, nil)
}

func (s *Subscription) onDeliveryFailed(ex *exchange.Exchange, err error) {
	if ex == s.cur && s.state == subActive {
		s.cur = nil
		s.lost(fmt.Errorf("client: %w", err), s.sess)
	}
}

// lost ends the current subscription and schedules the next attempt. defunct names a
// session that stopped answering.
func (s *Subscription) lost(err error, defunct *session.Secure) {
	if s.state == subClosed || s.state == subWaiting {
		return
	}
	if s.liveness != nil {
		s.liveness.Stop()
		s.liveness = nil
	}
	if s.t != nil {
		t := s.t
		s.t = nil
		t.cancel()
	}
	if s.cur != nil {
		s.cur.Close()
		s.cur = nil
	}
	if defunct != nil && s.p.Defunct != nil {
		s.p.Defunct(defunct)
	}
	if !s.p.Resubscribe {
		s.stop(err)
		return
	}
	var b [4]byte
	_, _ = s.e.cfg.Rand.Read(b[:])
	wait := ResubscribeDelay(s.retries, binary.BigEndian.Uint32(b[:]))
	s.retries++
	s.state = subWaiting
	s.e.logf("subscription lost (%v); resubscribing in %v", err, wait)
	if s.p.OnError != nil {
		s.p.OnError(err, wait)
	}
	if s.state != subWaiting { // OnError closed it
		return
	}
	s.retry = s.e.after(wait, func() {
		s.retry = nil
		if s.state == subWaiting {
			s.connect()
		}
	})
}

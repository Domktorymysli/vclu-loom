package im

import (
	"crypto/rand"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// DefaultResponseTimeout bounds how long an exchange waits for the peer's next
// action (a StatusResponse between report chunks, the request after a Timed Request).
const DefaultResponseTimeout = 30 * time.Second

// Config configures a Server.
type Config struct {
	Exchanges *exchange.Manager
	Clock     clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post  func(func())
	Model DataModel
	// Access is the Access Control check (6.6.6.2); nil grants only commissioning PASE subjects.
	Access func(access.SubjectDescriptor, access.RequestPath, access.Privilege) bool
	// PendingFabric returns the fabric index added under the fail-safe and not yet
	// committed, 0 for none; a CASE subject on it is commissioning (6.6.6.3).
	PendingFabric func() uint8
	// ResponseTimeout; 0 means DefaultResponseTimeout.
	ResponseTimeout time.Duration
	// OnError, when set, is told about requests that failed to be answered.
	OnError func(error)
	// Events is the node's event store; nil: no events.
	Events *EventStore
	// Rand draws subscription IDs; nil is crypto/rand.
	Rand io.Reader
	// MaxSubscriptions; 0 means DefaultMaxSubscriptions.
	MaxSubscriptions int
	// InvokeTimeout bounds a deferred command; 0 means DefaultInvokeTimeout.
	InvokeTimeout time.Duration
	// MaxPendingInvokes caps deferred invokes in all; 0 means DefaultMaxPendingInvokes.
	MaxPendingInvokes int
	// MaxPendingInvokesPerSession caps them per session; 0 means DefaultMaxPendingInvokesPerSession.
	MaxPendingInvokesPerSession int
	// Fabrics counts the node's fabrics: each gets an equal share of MaxPendingInvokes.
	// nil counts one.
	Fabrics func() int
}

// NewServer registers the Interaction Model protocol on cfg.Exchanges (when set).
func NewServer(cfg Config) *Server {
	if cfg.Access == nil {
		cfg.Access = func(sd access.SubjectDescriptor, p access.RequestPath, want access.Privilege) bool {
			return access.Check(nil, sd, p, want, nil)
		}
	}
	if cfg.ResponseTimeout == 0 {
		cfg.ResponseTimeout = DefaultResponseTimeout
	}
	if cfg.Post == nil {
		cfg.Post = func(f func()) { f() }
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.MaxSubscriptions == 0 {
		cfg.MaxSubscriptions = DefaultMaxSubscriptions
	}
	if cfg.InvokeTimeout == 0 {
		cfg.InvokeTimeout = DefaultInvokeTimeout
	}
	if cfg.MaxPendingInvokes == 0 {
		cfg.MaxPendingInvokes = DefaultMaxPendingInvokes
	}
	if cfg.MaxPendingInvokesPerSession == 0 {
		cfg.MaxPendingInvokesPerSession = DefaultMaxPendingInvokesPerSession
	}
	s := &Server{cfg: cfg, inflight: map[*session.Secure]int{}}
	if cfg.Events != nil {
		cfg.Events.onLog = s.eventLogged
	}
	if cfg.Exchanges != nil {
		cfg.Exchanges.Register(message.ProtocolInteractionModel, func(e *exchange.Exchange) exchange.Delegate {
			sec, ok := e.Session().(*session.Secure)
			if !ok {
				return nil // the session layer already refuses unencrypted IM messages
			}
			return &handler{s: s, sess: sec}
		})
	}
	return s
}

// Subject derives the Incoming Subject Descriptor of a secure session (6.6.6.3).
func (s *Server) Subject(sess *session.Secure) access.SubjectDescriptor {
	switch sess.Kind() {
	case session.PASE:
		return access.SubjectDescriptor{AuthMode: access.PASE, Subject: access.PASESubject(0),
			FabricIndex: sess.FabricIndex(), IsCommissioning: true}
	case session.CASE:
		pending := uint8(0)
		if s.cfg.PendingFabric != nil {
			pending = s.cfg.PendingFabric()
		}
		f := sess.FabricIndex()
		return access.SubjectDescriptor{AuthMode: access.CASE, Subject: sess.PeerNode(), CATs: sess.PeerCATs(),
			FabricIndex: f, IsCommissioning: f != 0 && f == pending}
	}
	return access.SubjectDescriptor{}
}

// handler is one Interaction Model exchange on the responder side.
type handler struct {
	s     *Server
	sess  *session.Secure
	ex    *exchange.Exchange
	timer clock.Timer
	sub   *subscription // a Subscribe transaction being primed
	// state between messages
	report   *Report   // a Read still producing chunks
	timedEnd time.Time // a Timed Request was answered: the action must come before this
	timed    bool
	writing  bool // a chunked Write is in progress
	writeACL map[aclKey]bool
	inv      *invocation // an Invoke waiting for deferred commands
}

func (h *handler) arm(e *exchange.Exchange) {
	h.stop()
	h.timer = h.s.cfg.Clock.AfterFunc(h.s.cfg.ResponseTimeout, func() {
		h.s.cfg.Post(func() {
			h.dropSub()
			e.Close()
		})
	})
}

// dropSub ends a subscription whose Subscribe transaction failed.
func (h *handler) dropSub() {
	if h.sub != nil {
		h.sub.priming = nil
		h.s.terminate(h.sub)
		h.sub = nil
	}
	h.report = nil
}

func (h *handler) stop() {
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
}

func (h *handler) send(e *exchange.Exchange, op uint8, b []byte) bool {
	if err := e.Send(message.ProtocolInteractionModel, op, b, 0); err != nil {
		h.fail(err)
		e.Close()
		return false
	}
	return true
}

func (h *handler) fail(err error) {
	if h.s.cfg.OnError != nil {
		h.s.cfg.OnError(err)
	}
}

// status sends a StatusResponse and, for an error, ends the interaction (8.3.1.2).
func (h *handler) status(e *exchange.Exchange, st Status) {
	b, _ := StatusResponse{Status: st}.Encode()
	if h.send(e, OpStatusResponse, b) && st != Success {
		h.stop()
		h.dropSub()
		e.Close()
	}
}

func (h *handler) context(e *exchange.Exchange) *Context {
	return &Context{Subject: h.s.Subject(h.sess), Session: h.sess, Exchange: e}
}

func (h *handler) OnDeliveryFailed(e *exchange.Exchange, err error) {
	h.stop()
	h.dropSub()
	h.fail(err)
	e.Close()
}

func (h *handler) OnMessage(e *exchange.Exchange, ph *message.ProtocolHeader, payload []byte) {
	h.ex = e
	h.onMessage(e, ph, payload)
	h.s.CheckVersions() // a write or a command may have changed attributes
	h.s.reportDue()
}

func (h *handler) onMessage(e *exchange.Exchange, ph *message.ProtocolHeader, payload []byte) {
	if ph.Protocol != message.ProtocolInteractionModel {
		h.status(e, InvalidAction)
		return
	}
	h.stop()
	switch {
	case h.inv != nil:
		h.inv.drop() // 8.2.5.3: nothing is expected while the response is pending
		h.status(e, InvalidAction)
		return
	case h.report != nil:
		h.nextChunk(e, ph.Opcode, payload)
		return
	case h.writing && ph.Opcode == OpWriteRequest:
		h.write(e, payload)
		return
	case h.timed:
		if ph.Opcode != OpWriteRequest && ph.Opcode != OpInvokeRequest {
			h.status(e, InvalidAction)
			return
		}
		h.timed = false
		if h.s.cfg.Clock.Now().After(h.timedEnd) {
			h.status(e, Timeout) // 8.7.2.3, 8.8.2.3 step 1
			return
		}
		h.action(e, ph.Opcode, payload, true)
		return
	case h.writing:
		h.status(e, InvalidAction)
		return
	}
	h.action(e, ph.Opcode, payload, false)
}

// action handles the first action of a transaction, or the one after a Timed Request.
func (h *handler) action(e *exchange.Exchange, op uint8, payload []byte, timed bool) {
	switch op {
	case OpReadRequest:
		req, err := DecodeReadRequest(payload)
		if err != nil {
			h.status(e, InvalidAction)
			return
		}
		rep, err := h.s.Read(h.context(e), req)
		if err != nil {
			h.status(e, StatusOf(err).Status)
			return
		}
		h.report = rep
		h.nextChunk(e, 0, nil)
	case OpWriteRequest:
		h.timed = timed
		h.write(e, payload)
	case OpInvokeRequest:
		req, err := DecodeInvokeRequest(payload)
		if err != nil {
			h.status(e, InvalidAction)
			return
		}
		if req.TimedRequest != timed {
			h.status(e, TimedRequestMismatch) // 8.8.2.3 steps 2-3
			return
		}
		h.startInvoke(e, req, timed)
	case OpTimedRequest:
		if timed {
			h.status(e, InvalidAction)
			return
		}
		req, err := DecodeTimedRequest(payload)
		if err != nil {
			h.status(e, InvalidAction)
			return
		}
		b, _ := StatusResponse{Status: Success}.Encode()
		if !h.send(e, OpStatusResponse, b) {
			return
		}
		h.timed = true
		h.timedEnd = h.s.cfg.Clock.Now().Add(time.Duration(req.Timeout) * time.Millisecond)
		h.arm(e)
	case OpSubscribeRequest:
		req, err := DecodeSubscribeRequest(payload)
		if err != nil {
			h.status(e, InvalidAction)
			return
		}
		sub, rep, err := h.s.subscribe(h.context(e), h, req)
		if err != nil {
			h.status(e, StatusOf(err).Status)
			return
		}
		h.sub, h.report = sub, rep
		h.nextChunk(e, 0, nil)
	default:
		h.status(e, InvalidAction)
	}
}

func (h *handler) write(e *exchange.Exchange, payload []byte) {
	req, err := DecodeWriteRequest(payload)
	if err != nil {
		h.status(e, InvalidAction)
		return
	}
	if req.TimedRequest != h.timed {
		h.status(e, TimedRequestMismatch) // 8.7.2.3
		return
	}
	if req.MoreChunked && h.timed {
		h.status(e, InvalidAction) // a Timed Write is not chunked (10.7.6.2)
		return
	}
	ctx := h.context(e)
	ctx.Timed = h.timed
	if h.writeACL == nil {
		h.writeACL = map[aclKey]bool{}
	}
	ctx.writeACL = h.writeACL // one cache for all chunks of the transaction
	resp, err := h.s.Write(ctx, req)
	if err != nil {
		h.status(e, StatusOf(err).Status)
		return
	}
	defer ctx.runAfter() // as for Invoke: whatever happens to the response
	h.writing = req.MoreChunked
	if !req.SuppressResponse || req.MoreChunked {
		b, err := resp.Encode()
		if err != nil {
			h.fail(err)
			h.status(e, Failure)
			return
		}
		if !h.send(e, OpWriteResponse, b) {
			return
		}
	}
	if h.writing {
		h.arm(e)
		return
	}
	e.Close()
}

// nextChunk sends the next report chunk; after the first it needs the client's
// SUCCESS StatusResponse to the previous one (10.2.3, 8.4.3.4). A subscription's
// last priming chunk needs one too, then the SubscribeResponse activates it (8.5.3.2).
func (h *handler) nextChunk(e *exchange.Exchange, op uint8, payload []byte) {
	if payload != nil {
		m, err := DecodeStatusResponse(payload)
		if op != OpStatusResponse || err != nil || m.Status != Success {
			if op != OpStatusResponse || err != nil {
				h.status(e, InvalidAction)
			} else {
				e.Close() // the client ended the read
			}
			h.dropSub()
			return
		}
		if h.report.Done() {
			h.activate(e)
			return
		}
	}
	b, err := h.report.Next()
	if err != nil {
		h.fail(err)
		h.status(e, Failure)
		h.dropSub()
		return
	}
	if !h.send(e, OpReportData, b) {
		h.dropSub()
		return
	}
	if h.report.Done() && h.sub == nil {
		h.report = nil
		e.Close()
		return
	}
	h.arm(e)
}

// activate answers the primed subscription with its SubscribeResponse (8.5.3.2).
func (h *handler) activate(e *exchange.Exchange) {
	sub, rep := h.sub, h.report
	h.sub, h.report = nil, nil
	if sub.gone {
		e.Close() // terminated while primed (KeepSubscriptions false, session or fabric gone)
		return
	}
	b, err := SubscribeResponse{SubscriptionID: sub.id, MaxInterval: sub.maxInterval}.Encode()
	if err != nil || !h.send(e, OpSubscribeResponse, b) {
		h.s.terminate(sub)
		return
	}
	if rep.eventsNext > sub.eventMin {
		sub.eventMin = rep.eventsNext
	}
	e.Close()
	sub.activate()
}

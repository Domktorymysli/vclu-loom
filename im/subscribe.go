package im

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Subscription limits. 2.11.2.2 guarantees every fabric 3 subscriptions of 3 paths;
// the table holds DefaultMaxSubscriptions in all (CHIP: CHIP_IM_MAX_NUM_SUBSCRIPTIONS,
// 3 per fabric of 16) and a full table takes room from fabrics above their 3.
const (
	SubscriptionsPerFabric  = 3
	DefaultMaxSubscriptions = 48
	// Report transactions in flight per session and in all: subscribers that never answer cannot
	// hold the exchange pool; the rest of it stays for exchanges peers open. A session always
	// gets SharedReportsPerSession; above that only while half of MaxReportsInFlight is free, so
	// silent sessions cannot take every slot from the other subscribers.
	SharedReportsPerSession = 2
	MaxReportsPerSession    = 8
	MaxReportsInFlight      = 16
	// reportRetry is the wait before a report that found no free exchange tries again.
	reportRetry = time.Second
)

// DirtyReporter is a Cluster that tells the server about its own changes with
// Server.MarkDirty (e.g. Quieter Reporting, 7.7.8); its DataVersion is then not watched.
type DirtyReporter interface {
	MarksDirty() bool
}

// subscription is one Subscribe interaction on the publisher (8.5).
type subscription struct {
	s              *Server
	id             uint32
	seq            uint64 // creation order, for eviction
	sess           *session.Secure
	fabric         uint8
	peer           uint64
	attrs          []AttributePath // error-free paths only (8.5.3.4)
	events         []EventPath
	fabricFiltered bool
	min, max       time.Duration
	maxInterval    uint16
	dirty          dirtySet
	eventMin       uint64
	urgent         bool // an urgent event is queued (8.5)
	active         bool
	gone           bool
	last           time.Time // start of the last Report transaction, or activation
	timer          clock.Timer
	report         *reporter // the Report transaction in flight
	priming        *handler  // the Subscribe transaction, until activation
	waiting        bool      // a report is due but the session or the server has too many in flight
}

// ReportsInFlight is the number of Report transactions waiting for their StatusResponse.
func (s *Server) ReportsInFlight() int { return s.inflightN }

// reportEnded frees a report's slot and lets the subscriptions waiting for one try again.
func (s *Server) reportEnded(sess *session.Secure) {
	if s.inflight[sess]--; s.inflight[sess] <= 0 {
		delete(s.inflight, sess)
	}
	s.inflightN--
	for _, sub := range slices.Clone(s.subs) {
		if sub.waiting && !sub.gone {
			sub.waiting = false
			sub.schedule()
		}
	}
}

// Subscriptions is the number of subscriptions, pending ones included.
func (s *Server) Subscriptions() int { return len(s.subs) }

// SubscriptionIntervals returns a subscription's min interval floor and max interval (seconds).
func (s *Server) SubscriptionIntervals(id uint32) (min, max uint16, ok bool) {
	for _, sub := range s.subs {
		if sub.id == id {
			return uint16(sub.min / time.Second), sub.maxInterval, true
		}
	}
	return 0, 0, false
}

// sameSubscriber: the same fabric and peer node (CHIP ReadHandler::IsFromSubscriber); over PASE the same session.
func (sub *subscription) sameSubscriber(sess *session.Secure) bool {
	if sess.Kind() == session.PASE || sub.sess.Kind() == session.PASE {
		return sub.sess == sess
	}
	return sub.fabric == sess.FabricIndex() && sub.peer == sess.PeerNode()
}

// subscribe processes a Subscribe Request (8.5.2.3, 8.4.3.2): it registers a pending
// subscription and returns the priming report, or a Status for a StatusResponse.
func (s *Server) subscribe(ctx *Context, h *handler, req SubscribeRequest) (*subscription, *Report, error) {
	if !req.KeepSubscriptions {
		for _, sub := range slices.Clone(s.subs) {
			if sub.sameSubscriber(h.sess) {
				s.terminate(sub)
			}
		}
	}
	ctx.FabricFiltered = req.FabricFiltered
	if len(req.AttributeRequests) > MaxReadPaths || len(req.EventRequests) > MaxReadPaths ||
		len(req.DataVersionFilters) > MaxReadPaths || len(req.EventFilters) > MaxReadPaths {
		return nil, nil, PathsExhausted
	}
	for _, p := range req.AttributeRequests {
		if !validRead(p) {
			return nil, nil, InvalidAction
		}
	}
	for _, p := range req.EventRequests {
		if !ValidEventPath(p) {
			return nil, nil, InvalidAction
		}
	}
	attrs := s.errorFree(ctx, req.AttributeRequests)
	statuses, events, err := s.eventPaths(ctx, req.EventRequests)
	if err != nil {
		return nil, nil, err
	}
	events = slices.DeleteFunc(events, func(p EventPath) bool { return !s.eventsExist(ctx, p) })
	if len(attrs) == 0 && len(events) == 0 {
		return nil, nil, InvalidAction // 8.4.3.2 step 7.a
	}
	if req.MinIntervalFloor > req.MaxIntervalCeiling {
		return nil, nil, InvalidAction // step 7.b
	}
	if !s.makeRoom(h.sess.FabricIndex()) {
		return nil, nil, ResourceExhausted // 8.2.5.3 step 4.d
	}
	id, err := s.subscriptionID()
	if err != nil {
		return nil, nil, err
	}
	// Non-ICD: the max interval is the subscriber's ceiling, as CHIP's ReadHandler (8.5.3.2 allows up to
	// max(3600, ceiling)); a ceiling of 0 becomes 1 s so reports are not sent back to back.
	maxInterval := max(req.MaxIntervalCeiling, 1)
	s.seq++
	sub := &subscription{s: s, id: id, seq: s.seq, sess: h.sess, fabric: h.sess.FabricIndex(), peer: h.sess.PeerNode(),
		attrs: attrs, events: events, fabricFiltered: req.FabricFiltered, priming: h,
		min: time.Duration(req.MinIntervalFloor) * time.Second, max: time.Duration(maxInterval) * time.Second,
		maxInterval: maxInterval, eventMin: eventMin(ctx, req.EventFilters)}
	if s.versions == nil {
		s.versions = s.snapshot()
	}
	s.subs = append(s.subs, sub)
	rep := &Report{s: s, ctx: ctx, req: req.ReadRequest, subID: dm.Some(id), subscribe: true}
	rep.req.EventRequests = nil
	if err := rep.addEvents(statuses, events, sub.eventMin); err != nil {
		s.terminate(sub)
		return nil, nil, err
	}
	return sub, rep, nil
}

// errorFree keeps the request paths that are wildcards or concrete paths without a status
// (8.4.3.2 steps 1-2), and drops wildcards that expand to nothing readable.
func (s *Server) errorFree(ctx *Context, paths []AttributePath) []AttributePath {
	var out []AttributePath
	for _, p := range paths {
		concrete := p.Endpoint.Present() && p.Cluster.Present() && p.Attribute.Present()
		for _, cp := range ExpandAttributePath(s.cfg.Model, p) {
			if _, _, st := s.attrStatus(ctx, cp, concrete); st == Success {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// eventsExist reports whether an event path covers at least one existent event the subject may read.
func (s *Server) eventsExist(ctx *Context, p EventPath) bool {
	for _, ep := range s.cfg.Model.Endpoints() {
		for _, cl := range s.cfg.Model.Clusters(ep) {
			info := cl.Info()
			for _, ev := range info.Events {
				if p.Covers(ConcreteEventPath{ep, info.ID, ev.ID}) && s.eventStatus(ctx, ConcreteEventPath{ep, info.ID, ev.ID}) == Success {
					return true
				}
			}
		}
	}
	return false
}

// makeRoom keeps the table within MaxSubscriptions: when full, the oldest subscription of the
// fabric holding the most goes, if that fabric is above SubscriptionsPerFabric or is the requester's.
func (s *Server) makeRoom(fabric uint8) bool {
	if len(s.subs) < s.cfg.MaxSubscriptions {
		return true
	}
	count := map[uint8]int{}
	var order []uint8 // fabrics by their oldest subscription, for a deterministic choice
	for _, sub := range s.subs {
		if count[sub.fabric] == 0 {
			order = append(order, sub.fabric)
		}
		count[sub.fabric]++
	}
	victim := -1
	for _, f := range order {
		n := count[f]
		if n <= SubscriptionsPerFabric && (f != fabric || n < SubscriptionsPerFabric) {
			continue
		}
		if victim < 0 || n > count[uint8(victim)] || n == count[uint8(victim)] && f == fabric {
			victim = int(f)
		}
	}
	if victim < 0 {
		return false
	}
	for _, sub := range s.subs { // oldest first
		if sub.fabric == uint8(victim) {
			s.terminate(sub)
			return true
		}
	}
	return false
}

func (s *Server) subscriptionID() (uint32, error) {
	for {
		var b [4]byte
		if _, err := io.ReadFull(s.cfg.Rand, b[:]); err != nil {
			return 0, err
		}
		id := binary.LittleEndian.Uint32(b[:])
		if !slices.ContainsFunc(s.subs, func(sub *subscription) bool { return sub.id == id }) {
			return id, nil
		}
	}
}

// terminate ends a subscription (8.5) and the Report transaction it has in flight.
func (s *Server) terminate(sub *subscription) {
	if sub.gone {
		return
	}
	sub.gone = true
	if h := sub.priming; h != nil && h.ex != nil {
		sub.priming = nil
		h.stop()
		h.sub, h.report = nil, nil
		h.ex.Close()
	}
	if sub.timer != nil {
		sub.timer.Stop()
	}
	r := sub.report
	if r != nil {
		sub.report = nil
		r.stop()
		r.ex.Close()
	}
	s.subs = slices.DeleteFunc(s.subs, func(x *subscription) bool { return x == sub })
	if len(s.subs) == 0 {
		s.versions = nil
	}
	if r != nil {
		s.reportEnded(sub.sess)
	}
}

// SessionClosed ends the subscriptions and waiting invokes of a closed session:
// their reports and responses cannot be sent.
func (s *Server) SessionClosed(sess *session.Secure) {
	for _, inv := range slices.Clone(s.invokes) {
		if inv.h.sess == sess {
			inv.cancel()
		}
	}
	for _, sub := range slices.Clone(s.subs) {
		if sub.sess == sess {
			s.terminate(sub)
		}
	}
}

// FabricRemoved ends the subscriptions of a removed fabric.
func (s *Server) FabricRemoved(fabric uint8) {
	for _, sub := range slices.Clone(s.subs) {
		if sub.fabric == fabric {
			s.terminate(sub)
		}
	}
}

// ReportNow starts a Report transaction on every active subscription that has none in
// flight, whatever its min interval (the ShutDown event, 11.1.6.2).
func (s *Server) ReportNow() {
	for _, sub := range slices.Clone(s.subs) {
		if sub.active && !sub.gone && sub.report == nil {
			sub.startReport()
		}
	}
}

// CloseSubscriptions ends every subscription (node shutdown).
func (s *Server) CloseSubscriptions() {
	for _, sub := range slices.Clone(s.subs) {
		s.terminate(sub)
	}
}

// activate starts the subscription once its SubscribeResponse is sent (8.5.3.2).
func (sub *subscription) activate() {
	sub.priming = nil
	sub.active = true
	sub.last = sub.s.cfg.Clock.Now()
	sub.schedule()
}

// MarkDirty tells the subscriptions that attribute data under p changed (wildcards
// allowed); each reports it as soon as its min interval allows (8.5).
func (s *Server) MarkDirty(p AttributePath) {
	if e, ok := p.Endpoint.Get(); ok && s.versions != nil {
		if c, ok := p.Cluster.Get(); ok {
			if cl, _ := findCluster(s.cfg.Model, e, c); cl != nil {
				s.versions[ConcretePath{e, c, 0}] = cl.DataVersion()
			}
		}
	}
	for _, sub := range s.subs {
		if slices.ContainsFunc(sub.attrs, func(q AttributePath) bool { return intersects(q, p) }) {
			sub.dirty.insert(p)
			sub.schedule()
		}
	}
}

// CheckVersions marks dirty every cluster whose data version moved since the last check (7.10.3).
// The server runs it after each request and before each report; changes made outside the
// Interaction Model call it (or MarkDirty) to be reported without delay.
func (s *Server) CheckVersions() {
	if s.versions == nil {
		return
	}
	old := s.versions
	s.versions = s.snapshot()
	for k, v := range s.versions {
		if ov, ok := old[k]; !ok || ov != v {
			s.MarkDirty(AttributePath{Endpoint: some(k.Endpoint), Cluster: some(k.Cluster)})
		}
	}
}

// snapshot is the data version of every watched cluster, keyed with Attribute 0.
func (s *Server) snapshot() map[ConcretePath]uint32 {
	m := map[ConcretePath]uint32{}
	for _, ep := range s.cfg.Model.Endpoints() {
		for _, cl := range s.cfg.Model.Clusters(ep) {
			if d, ok := cl.(DirtyReporter); ok && d.MarksDirty() {
				continue
			}
			m[ConcretePath{ep, cl.Info().ID, 0}] = cl.DataVersion()
		}
	}
	return m
}

// eventLogged triggers a report for subscriptions with an urgent path to the event (8.5),
// only when the subscriber may read it: an early report would tell that it happened.
func (s *Server) eventLogged(r *EventRecord) {
	for _, sub := range s.subs {
		urgent := slices.DeleteFunc(slices.Clone(sub.events), func(p EventPath) bool { return !p.IsUrgent.Or(false) })
		if len(urgent) == 0 || sub.gone {
			continue
		}
		ctx := &Context{Subject: s.Subject(sub.sess), Session: sub.sess, FabricFiltered: sub.fabricFiltered}
		if s.eventVisible(ctx, urgent, r) {
			sub.urgent = true
			sub.schedule()
		}
	}
}

// schedule arms the timer for the next Report transaction: at the max interval, or at the
// min interval when there are changes or urgent events (8.5).
func (sub *subscription) schedule() {
	if sub.timer != nil {
		sub.timer.Stop()
		sub.timer = nil
	}
	if !sub.active || sub.gone || sub.report != nil {
		return
	}
	now := sub.s.cfg.Clock.Now()
	due := sub.last.Add(sub.max)
	if sub.pending() {
		if m := sub.last.Add(sub.min); m.Before(due) {
			due = m
		}
	}
	d := max(due.Sub(now), 0)
	sub.timer = sub.s.cfg.Clock.AfterFunc(d, func() { sub.s.cfg.Post(sub.fire) })
}

// reportDue starts the reports that are due (min interval passed) at the end of a request,
// so they leave before the peer's next request is handled; TC_FAN_3_1 counts reports right
// after a read. CHIP schedules its reporting engine (ScheduleRun through ScheduleWork) for
// the next turn of its event loop. A waiting subscription is left to reportEnded: startReport
// would find the same slots taken.
func (s *Server) reportDue() {
	now := s.cfg.Clock.Now()
	for _, sub := range slices.Clone(s.subs) {
		if sub.active && !sub.gone && sub.report == nil && sub.pending() && !now.Before(sub.last.Add(sub.min)) {
			sub.startReport()
		}
	}
}

func (sub *subscription) pending() bool { return len(sub.dirty) > 0 || sub.urgent }

func (sub *subscription) fire() {
	if sub.gone || !sub.active || sub.report != nil {
		return
	}
	sub.s.CheckVersions()
	if sub.gone {
		return
	}
	now := sub.s.cfg.Clock.Now()
	if now.Before(sub.last.Add(sub.max)) && (!sub.pending() || now.Before(sub.last.Add(sub.min))) {
		sub.schedule()
		return
	}
	sub.startReport()
}

// startReport opens an exchange on the subscription's session and sends a Report
// transaction (8.6): the dirty paths, the queued events, or nothing (liveness).
func (sub *subscription) startReport() {
	s := sub.s
	if sub.timer != nil {
		sub.timer.Stop()
		sub.timer = nil
	}
	n := s.inflight[sub.sess]
	if n >= MaxReportsPerSession || s.inflightN >= MaxReportsInFlight ||
		n >= SharedReportsPerSession && s.inflightN >= MaxReportsInFlight/2 {
		sub.waiting = true // reportEnded wakes it
		return
	}
	r := &reporter{sub: sub}
	ex, err := s.cfg.Exchanges.NewExchange(sub.sess, r)
	if errors.Is(err, exchange.ErrTooManyExchanges) {
		// The pool is full for now: the changes stay dirty and the report tries again.
		sub.timer = s.cfg.Clock.AfterFunc(reportRetry, func() { s.cfg.Post(sub.fire) })
		return
	}
	if err != nil {
		s.fail(err)
		s.terminate(sub)
		return
	}
	ctx := &Context{Subject: s.Subject(sub.sess), Session: sub.sess, FabricFiltered: sub.fabricFiltered}
	dirty := sub.dirty
	sub.dirty, sub.urgent = nil, false
	rep := &Report{s: s, ctx: ctx, subID: dm.Some(sub.id), subscribe: true, changes: true,
		req: ReadRequest{FabricFiltered: sub.fabricFiltered}, dirty: dirty.covers}
	if len(dirty) > 0 {
		rep.req.AttributeRequests = sub.attrs
	}
	if err := rep.addEvents(nil, sub.events, sub.eventMin); err != nil {
		ex.Close()
		s.fail(err)
		s.terminate(sub)
		return
	}
	r.ex, r.rep, r.ctx = ex, rep, ctx
	sub.report = r
	s.inflight[sub.sess]++
	s.inflightN++
	sub.last = s.cfg.Clock.Now()
	r.next()
}

func (s *Server) fail(err error) {
	if s.cfg.OnError != nil {
		s.cfg.OnError(err)
	}
}

// reporter is the publisher's side of one Report transaction.
type reporter struct {
	sub   *subscription
	rep   *Report
	ex    *exchange.Exchange
	ctx   *Context
	timer clock.Timer
}

func (r *reporter) stop() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
}

// next sends the next chunk and waits for its StatusResponse (8.6.1).
func (r *reporter) next() {
	s := r.sub.s
	b, err := r.rep.Next()
	if err == nil {
		err = r.ex.Send(message.ProtocolInteractionModel, OpReportData, b, 0)
	}
	if err != nil {
		s.fail(err)
		s.terminate(r.sub)
		return
	}
	r.timer = s.cfg.Clock.AfterFunc(s.cfg.ResponseTimeout, func() {
		s.cfg.Post(func() {
			if r.sub.report == r {
				s.terminate(r.sub) // no StatusResponse: the publisher may terminate (8.5)
			}
		})
	})
}

func (r *reporter) OnMessage(e *exchange.Exchange, ph *message.ProtocolHeader, payload []byte) {
	r.stop()
	s, sub := r.sub.s, r.sub
	if sub.report != r {
		e.Close()
		return
	}
	m, err := DecodeStatusResponse(payload)
	if ph.Protocol != message.ProtocolInteractionModel || ph.Opcode != OpStatusResponse || err != nil {
		b, _ := StatusResponse{Status: InvalidAction}.Encode()
		_ = e.Send(message.ProtocolInteractionModel, OpStatusResponse, b, 0)
		s.terminate(sub)
		return
	}
	if m.Status != Success {
		s.terminate(sub) // 8.5: a status other than SUCCESS terminates the subscription
		return
	}
	if !r.rep.Done() {
		r.next()
		return
	}
	sub.report = nil
	if r.rep.eventsNext > sub.eventMin {
		sub.eventMin = r.rep.eventsNext
	}
	e.Close()
	s.reportEnded(sub.sess)
	s.CheckVersions()
	sub.schedule()
}

func (r *reporter) OnDeliveryFailed(e *exchange.Exchange, err error) {
	r.stop()
	r.sub.s.fail(err)
	if r.sub.report == r {
		r.sub.s.terminate(r.sub)
	}
}

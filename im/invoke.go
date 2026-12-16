package im

import (
	"errors"
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// MaxPathsPerInvoke is the number of CommandDataIBs accepted in one Invoke
// Request (11.1.5.23, Basic Information MaxPathsPerInvoke).
const MaxPathsPerInvoke = 1

// DefaultInvokeTimeout bounds how long a deferred command waits for the application
// before it is answered TIMEOUT. A CHIP client waits its session's round trip plus
// kExpectedIMProcessingTime (2 s), about 10.5 s on an active LAN session (CommandSender.cpp:150).
const DefaultInvokeTimeout = 5 * time.Second

// Default limits of invokes waiting for the application: past them an Invoke Request is
// answered BUSY before it runs (8.2.5.3 step 4.c). 8 per session lets a hub send a scene of
// 8 lights at once; a fabric holds at most an equal share of the total (Config.Fabrics),
// so one fabric cannot take every slot from the others: 8 each up to 4 fabrics, 6 with 5.
const (
	DefaultMaxPendingInvokesPerSession = 8
	DefaultMaxPendingInvokes           = 32
)

// emptyFields is an anonymous empty structure, the fields of a command sent without CommandFields.
var emptyFields = []byte{0x15, 0x18}

// DecodeFields decodes command fields into v; a malformed or incomplete request
// is INVALID_COMMAND (8.8.2.3, Invoke Execution step 1.a.i).
func DecodeFields(r *tlv.Reader, v interface{ DecodeTLV(*tlv.Reader) error }) error {
	if err := v.DecodeTLV(r); err != nil {
		return errors.Join(InvalidCommand, err)
	}
	return nil
}

// Deferred is a command whose response waits for the application (8.8.2.3 step 2.d,
// CHIP CommandHandler::Handle). Complete it on the node loop.
type Deferred struct {
	inv  *invocation
	slot int
	e    uint16
	cl   uint32
	c    CommandData
	done bool
}

// Complete answers the command: resp as from Cluster.Invoke, or the status of err.
// Later calls, and calls after the deadline or the end of the session, do nothing.
func (d *Deferred) Complete(resp Response, err error) {
	if d == nil || d.done {
		return
	}
	d.done = true
	inv := d.inv
	if inv.ended {
		return
	}
	inv.ibs[d.slot] = resultIB(d.e, d.cl, d.c, resp, err)
	if !inv.collecting {
		inv.waiting--
		if inv.waiting == 0 {
			inv.finish()
		}
	}
}

// invocation is one Invoke Request, possibly waiting for deferred commands.
type invocation struct {
	h          *handler // nil: answered synchronously (Server.Invoke)
	ctx        *Context
	suppress   bool
	ibs        []*InvokeResponseIB
	defers     []*Deferred
	collecting bool // the commands are still running
	waiting    int
	ended      bool
	timer      clock.Timer
}

// response is the Invoke Response and whether to send it (8.8.3.2).
func (inv *invocation) response() (InvokeResponse, bool) {
	var resp InvokeResponse
	data := false
	for _, ib := range inv.ibs {
		if ib == nil {
			continue
		}
		if ib.Command != nil {
			data = true
		}
		resp.InvokeResponses = append(resp.InvokeResponses, *ib)
	}
	return resp, !inv.suppress || data
}

// finish sends the response of a deferred invocation and ends it.
func (inv *invocation) finish() {
	h := inv.h
	inv.end()
	resp, send := inv.response()
	h.respond(h.ex, inv.ctx, resp, send)
}

// end stops the deadline and forgets the invocation; it no longer takes completions.
func (inv *invocation) end() {
	if inv.ended {
		return
	}
	inv.ended = true
	if inv.timer != nil {
		inv.timer.Stop()
	}
	if inv.h != nil {
		s := inv.h.s
		s.invokes = slices.DeleteFunc(s.invokes, func(x *invocation) bool { return x == inv })
		inv.h.inv = nil
	}
}

// expire answers the commands still waiting with TIMEOUT (8.10.1).
func (inv *invocation) expire() {
	if inv.ended {
		return
	}
	for _, d := range inv.defers {
		if !d.done {
			d.done = true
			inv.ibs[d.slot] = &InvokeResponseIB{Status: &CommandStatus{Path: Concrete(d.e, d.cl, d.c.Path.Command.Or(0)),
				Status: StatusIB{Status: Timeout}, Ref: d.c.Ref}}
		}
	}
	inv.finish()
}

// Invoke answers an Invoke Request at once (8.8.2.3, 8.8.3.2): Context.Defer returns
// nil, so every command answers synchronously. It returns the response, whether to
// send it (no response for SuppressResponse without command data), or an error
// Status for a StatusResponse instead.
func (s *Server) Invoke(ctx *Context, req InvokeRequest) (InvokeResponse, bool, error) {
	inv, err := s.invoke(ctx, req, nil)
	if err != nil {
		return InvokeResponse{}, false, err
	}
	resp, send := inv.response()
	return resp, send, nil
}

// invoke runs the commands; with h, commands may defer and inv.waiting counts them.
func (s *Server) invoke(ctx *Context, req InvokeRequest, h *handler) (*invocation, error) {
	if len(req.InvokeRequests) == 0 || len(req.InvokeRequests) > MaxPathsPerInvoke {
		return nil, InvalidAction
	}
	for _, c := range req.InvokeRequests {
		// Valid Command Paths (8.9.4.2): a wildcard endpoint is provisional and not supported,
		// as in CHIP (CommandPathIB GetConcreteCommandPath fails: INVALID_ACTION for the request).
		if !c.Path.Endpoint.Present() || !c.Path.Cluster.Present() || !c.Path.Command.Present() {
			return nil, InvalidAction
		}
	}
	inv := &invocation{h: h, ctx: ctx, suppress: req.SuppressResponse, collecting: true}
	for _, c := range req.InvokeRequests {
		e, cl, cmd := c.Path.Endpoint.Or(0), c.Path.Cluster.Or(0), c.Path.Command.Or(0)
		inv.ibs = append(inv.ibs, nil)
		if h != nil {
			ctx.inv, ctx.cur = inv, &Deferred{inv: inv, slot: len(inv.ibs) - 1, e: e, cl: cl, c: c}
		}
		ib := s.invokeOne(ctx, e, cl, cmd, c)
		d := ctx.deferred
		ctx.inv, ctx.cur, ctx.deferred = nil, nil, nil
		switch {
		case d != nil && ib == nil:
			inv.defers = append(inv.defers, d)
			if !d.done {
				inv.waiting++
			}
		case d != nil:
			d.done = true // the handler answered with an error: a late Complete is ignored
			inv.ibs[len(inv.ibs)-1] = ib
		default:
			inv.ibs[len(inv.ibs)-1] = ib
		}
	}
	inv.collecting = false
	return inv, nil
}

// invokeOne runs one command; nil is no response, or a deferred one (ctx.deferred set).
func (s *Server) invokeOne(ctx *Context, e uint16, cl, cmd uint32, c CommandData) *InvokeResponseIB {
	path := Concrete(e, cl, cmd)
	fail := func(st Status) *InvokeResponseIB {
		return &InvokeResponseIB{Status: &CommandStatus{Path: path, Status: StatusIB{Status: st}, Ref: c.Ref}}
	}
	if !s.allowed(ctx, e, cl, access.Operate) {
		return fail(UnsupportedAccess)
	}
	cluster, epOK := findCluster(s.cfg.Model, e, cl)
	switch {
	case !epOK:
		return fail(UnsupportedEndpoint)
	case cluster == nil:
		return fail(UnsupportedCluster)
	}
	info, ok := cluster.Info().command(cmd)
	switch {
	case !ok:
		return fail(UnsupportedCommand)
	case !s.allowed(ctx, e, cl, info.Privilege):
		return fail(UnsupportedAccess)
	case info.FabricScoped && ctx.Fabric() == 0:
		return fail(UnsupportedAccess)
	case info.Timed && !ctx.Timed:
		return fail(NeedsTimedInteraction)
	}
	fields := c.Fields
	if fields == nil {
		fields = emptyFields
	}
	r := tlv.NewReader(fields)
	if err := r.Next(); err != nil {
		return fail(InvalidCommand)
	}
	res, err := cluster.Invoke(ctx, cmd, r)
	if err == nil && ctx.deferred != nil {
		return nil
	}
	return resultIB(e, cl, c, res, err)
}

// resultIB is the InvokeResponseIB of a command's result (8.8.2.3 step 1.b-c).
func resultIB(e uint16, cl uint32, c CommandData, res Response, err error) *InvokeResponseIB {
	path := Concrete(e, cl, c.Path.Command.Or(0))
	if err != nil || res.Fields == nil {
		return &InvokeResponseIB{Status: &CommandStatus{Path: path, Status: StatusOf(err), Ref: c.Ref}}
	}
	w := tlv.NewWriter()
	if err := res.Fields.EncodeTLV(w, tlv.Anonymous()); err != nil {
		return &InvokeResponseIB{Status: &CommandStatus{Path: path, Status: StatusIB{Status: Failure}, Ref: c.Ref}}
	}
	b, err := w.Bytes()
	if err != nil {
		return &InvokeResponseIB{Status: &CommandStatus{Path: path, Status: StatusIB{Status: Failure}, Ref: c.Ref}}
	}
	return &InvokeResponseIB{Command: &CommandData{Path: Concrete(e, cl, res.Command), Fields: b, Ref: c.Ref}}
}

// invokeBusy reports whether sess, its fabric or the node holds as many waiting invokes as allowed.
func (s *Server) invokeBusy(sess *session.Secure) bool {
	if len(s.invokes) >= s.cfg.MaxPendingInvokes {
		return true
	}
	fabrics := 1
	if s.cfg.Fabrics != nil {
		fabrics = max(s.cfg.Fabrics(), 1)
	}
	share := max(s.cfg.MaxPendingInvokes/fabrics, 1)
	n, nf := 0, 0
	for _, inv := range s.invokes {
		if inv.h.sess == sess {
			n++
		}
		if inv.h.sess.FabricIndex() == sess.FabricIndex() {
			nf++
		}
	}
	return n >= s.cfg.MaxPendingInvokesPerSession || nf >= share
}

// PendingInvokes returns the number of invokes waiting for the application.
func (s *Server) PendingInvokes() int { return len(s.invokes) }

// CancelInvokes drops the waiting invokes without a response (the node shuts down).
func (s *Server) CancelInvokes() {
	for _, inv := range slices.Clone(s.invokes) {
		inv.cancel()
	}
}

// cancel ends a waiting invocation without a response; its exchange closes.
func (inv *invocation) cancel() {
	ex := inv.h.ex
	inv.drop()
	ex.Close()
}

// drop ends a waiting invocation; the commands ran, so their after-actions run.
func (inv *invocation) drop() {
	inv.end()
	inv.ctx.runAfter()
}

// startInvoke runs an Invoke Request on the handler's exchange (8.8.2.3).
func (h *handler) startInvoke(e *exchange.Exchange, req InvokeRequest, timed bool) {
	if h.s.invokeBusy(h.sess) {
		h.status(e, Busy)
		return
	}
	ctx := h.context(e)
	ctx.Timed = timed
	inv, err := h.s.invoke(ctx, req, h)
	if err != nil {
		h.status(e, StatusOf(err).Status)
		return
	}
	if inv.waiting == 0 {
		inv.ended = true
		resp, send := inv.response()
		h.respond(e, ctx, resp, send)
		return
	}
	// The response will be late: acknowledge the request now so the client does not
	// retransmit it (CHIP CommandHandlerImpl::FlushAcksRightAwayOnSlowCommand).
	e.FlushAck()
	h.inv = inv
	h.s.invokes = append(h.s.invokes, inv)
	inv.timer = h.s.cfg.Clock.AfterFunc(h.s.cfg.InvokeTimeout, func() {
		h.s.cfg.Post(inv.expire)
	})
}

// respond sends an Invoke Response and closes the exchange; the commands'
// after-actions run whatever happens to the response.
func (h *handler) respond(e *exchange.Exchange, ctx *Context, resp InvokeResponse, send bool) {
	defer h.s.CheckVersions()
	defer ctx.runAfter()
	if send {
		b, err := resp.Encode()
		if err != nil {
			h.fail(err)
			h.status(e, Failure)
			return
		}
		if len(b) > MaxPayload {
			h.status(e, ResourceExhausted)
			return
		}
		if !h.send(e, OpInvokeResponse, b) {
			return
		}
	}
	e.Close()
}

package im_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// deferAll makes the test cluster defer every command and keeps the handles.
func (x *imWorld) deferAll() *[]*im.Deferred {
	var ds []*im.Deferred
	x.cluster.invoke = func(ctx *im.Context, _ uint32, _ *tlv.Reader) (im.Response, error) {
		ds = append(ds, ctx.Defer())
		return im.Response{}, nil
	}
	return &ds
}

// countFrom counts the packets sent from a node from now on.
func (x *imWorld) countFrom(n *stacktest.Node) *int {
	c := 0
	x.w.Net.Drop = func(p transport.Packet) bool {
		if p.From == n.Addr {
			c++
		}
		return false
	}
	return &c
}

func invokeResponse(t *testing.T, c *stacktest.Call) im.InvokeResponse {
	t.Helper()
	m := c.Last()
	if m.Opcode != im.OpInvokeResponse {
		t.Fatalf("opcode %#x, want InvokeResponse", m.Opcode)
	}
	r, err := im.DecodeInvokeResponse(m.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func plainInvoke(t *testing.T) []byte {
	return mustEncode(t, im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdPlain, nil)}})
}

// Port of connectedhomeip src/app/tests/TestCommandInteraction.cpp at 3e201930,
// TestCommandSenderCommandAsyncSuccessResponseFlow (:2369): while the handle is held
// there is no response and both exchanges stay open; releasing it sends the response
// and nothing is left. Here also: the request is acknowledged at once (CHIP
// CommandHandlerImpl::FlushAcksRightAwayOnSlowCommand) and never retransmitted.
func TestCHIPCommandAsyncSuccessResponseFlow(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	devSent, ctrlSent := x.countFrom(x.dev), 0
	t0 := x.w.Clock.Now()
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
	x.w.Net.Flush()
	x.w.Net.Flush() // the device's immediate standalone ack
	if *devSent != 1 || x.w.Clock.Now() != t0 {
		t.Fatalf("device sent %d packets before any timer", *devSent)
	}
	x.w.Net.Drop = func(p transport.Packet) bool {
		if p.From == x.ctrl.Addr {
			ctrlSent++
		}
		return false
	}
	x.w.Clock.Advance(3 * time.Second)
	x.w.Run(time.Millisecond)
	if len(c.Got) != 0 || ctrlSent != 0 {
		t.Fatalf("got %d messages, client sent %d (retransmissions)", len(c.Got), ctrlSent)
	}
	if x.server.PendingInvokes() != 1 || x.dev.Ex.Count() != 1 || x.ctrl.Ex.Count() != 1 {
		t.Fatalf("pending %d, exchanges %d+%d", x.server.PendingInvokes(), x.dev.Ex.Count(), x.ctrl.Ex.Count())
	}
	(*ds)[0].Complete(im.Response{}, nil)
	x.w.Run(time.Second)
	r := invokeResponse(t, c)
	if len(r.InvokeResponses) != 1 || r.InvokeResponses[0].Status.Status.Status != im.Success {
		t.Fatalf("%+v", r)
	}
	c.Close()
	x.w.Run(time.Second)
	if x.server.PendingInvokes() != 0 || x.dev.Ex.Count() != 0 || x.ctrl.Ex.Count() != 0 || len(x.w.Clock.Pending()) != 0 {
		t.Fatalf("left: pending %d, exchanges %d+%d, timers %v", x.server.PendingInvokes(), x.dev.Ex.Count(), x.ctrl.Ex.Count(), x.w.Clock.Pending())
	}
	(*ds)[0].Complete(im.Response{}, im.Failure) // a second completion does nothing
	x.w.Run(time.Second)
	if len(c.Got) != 1 {
		t.Fatal("second response")
	}
}

// Port of CommandSenderDeletedWhenResponseIsPending (:2402): the client goes away while
// the response is pending; the late response is acknowledged and dropped, nothing leaks.
func TestCHIPCommandSenderDeletedWhenResponseIsPending(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
	x.w.Run(time.Millisecond)
	c.Close()
	x.w.Run(time.Millisecond)
	(*ds)[0].Complete(im.Response{}, nil)
	x.w.Run(time.Second)
	if len(c.Got) != 0 || x.server.PendingInvokes() != 0 || x.dev.Ex.Count() != 0 || x.ctrl.Ex.Count() != 0 {
		t.Fatalf("got %d, pending %d, exchanges %d+%d", len(c.Got), x.server.PendingInvokes(), x.dev.Ex.Count(), x.ctrl.Ex.Count())
	}
}

// Port of TestCommandHandler_ReleaseWithExchangeClosed (:2815): the session is released
// while the handle is held; releasing the handle afterwards is harmless.
func TestCHIPCommandHandlerReleaseWithExchangeClosed(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	after := false
	inner := x.cluster.invoke
	x.cluster.invoke = func(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
		ctx.After(func() { after = true })
		return inner(ctx, cmd, r)
	}
	x.dev.SM.OnClose(x.server.SessionClosed) // as node.New does
	devSent := x.countFrom(x.dev)
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
	x.w.Run(time.Millisecond)
	sent := *devSent
	x.devSession(t).Close()
	if x.server.PendingInvokes() != 0 || x.dev.Ex.Count() != 0 || !after {
		t.Fatalf("pending %d, exchanges %d, after ran %v", x.server.PendingInvokes(), x.dev.Ex.Count(), after)
	}
	(*ds)[0].Complete(im.Response{}, nil)
	x.w.Run(time.Minute)
	if *devSent != sent || len(c.Got) != 0 {
		t.Fatal("response sent on a closed session")
	}
}

// A command the application never completes is answered TIMEOUT (8.10.1) after
// Config.InvokeTimeout, below the client's response timeout; nothing is left.
func TestSpecInvokeDeadline(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	t0 := x.w.Clock.Now()
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{
		InvokeRequests: []im.CommandData{{Path: im.Concrete(1, testCluster, cmdPlain), Ref: dm.Some[uint16](3)}}}))
	x.w.Run(time.Millisecond)
	x.w.Clock.Set(t0.Add(im.DefaultInvokeTimeout - 10*time.Millisecond))
	x.w.Run(time.Millisecond)
	if len(c.Got) != 0 {
		t.Fatal("answered before the deadline")
	}
	x.w.Clock.Advance(10 * time.Millisecond)
	x.w.Run(time.Millisecond)
	r := invokeResponse(t, c)
	st := r.InvokeResponses[0].Status
	if st == nil || st.Status.Status != im.Timeout || st.Path != im.Concrete(1, testCluster, cmdPlain) || st.Ref.Or(0) != 3 {
		t.Fatalf("%+v", r)
	}
	(*ds)[0].Complete(im.Response{}, nil)
	c.Close()
	x.w.Run(time.Minute)
	if len(c.Got) != 1 || x.server.PendingInvokes() != 0 || x.dev.Ex.Count() != 0 || len(x.w.Clock.Pending()) != 0 {
		t.Fatalf("got %d, pending %d, exchanges %d, timers %v", len(c.Got), x.server.PendingInvokes(), x.dev.Ex.Count(), x.w.Clock.Pending())
	}
}

// Completions carry a status, an error's status or command data (8.8.2.3 step 1.b-c);
// a handler may complete before it returns; an error return answers at once.
func TestSpecDeferredResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		invoke func(ctx *im.Context) (im.Response, error)
		later  func(d *im.Deferred)
		check  func(r im.InvokeResponseIB) bool
	}{
		{"failure", func(ctx *im.Context) (im.Response, error) { ctx.Defer(); return im.Response{}, nil },
			func(d *im.Deferred) { d.Complete(im.Response{}, errors.New("CLU did not answer")) },
			func(r im.InvokeResponseIB) bool { return r.Status != nil && r.Status.Status.Status == im.Failure }},
		{"status", func(ctx *im.Context) (im.Response, error) { ctx.Defer(); return im.Response{}, nil },
			func(d *im.Deferred) { d.Complete(im.Response{}, im.Busy) },
			func(r im.InvokeResponseIB) bool { return r.Status != nil && r.Status.Status.Status == im.Busy }},
		{"data", func(ctx *im.Context) (im.Response, error) { ctx.Defer(); return im.Response{}, nil },
			func(d *im.Deferred) { d.Complete(im.Response{Command: 0x10, Fields: &echo{}}, nil) },
			func(r im.InvokeResponseIB) bool {
				return r.Command != nil && r.Command.Path == im.Concrete(1, testCluster, 0x10)
			}},
		{"synchronous", func(ctx *im.Context) (im.Response, error) {
			ctx.Defer().Complete(im.Response{}, im.ConstraintError)
			return im.Response{}, nil
		}, nil, func(r im.InvokeResponseIB) bool {
			return r.Status != nil && r.Status.Status.Status == im.ConstraintError
		}},
		{"error return", func(ctx *im.Context) (im.Response, error) { ctx.Defer(); return im.Response{}, im.InvalidCommand },
			func(d *im.Deferred) { d.Complete(im.Response{}, nil) },
			func(r im.InvokeResponseIB) bool {
				return r.Status != nil && r.Status.Status.Status == im.InvalidCommand
			}},
	} {
		x := newIMWorld(t)
		var d *im.Deferred
		x.cluster.invoke = func(ctx *im.Context, _ uint32, _ *tlv.Reader) (im.Response, error) {
			resp, err := tc.invoke(ctx)
			d = ctx.Defer()
			return resp, err
		}
		c := x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
		x.w.Run(time.Millisecond)
		if tc.later != nil {
			tc.later(d)
			x.w.Run(time.Millisecond)
		}
		if len(c.Got) != 1 {
			t.Fatalf("%s: %d messages", tc.name, len(c.Got))
		}
		if r := invokeResponse(t, c); !tc.check(r.InvokeResponses[0]) {
			t.Errorf("%s: %+v", tc.name, r.InvokeResponses[0])
		}
		if x.server.PendingInvokes() != 0 {
			t.Errorf("%s: still pending", tc.name)
		}
	}
}

// Server.Invoke, without an exchange, answers at once: Defer returns nil.
func TestSpecInvokeWithoutExchange(t *testing.T) {
	x := newIMWorld(t)
	var d *im.Deferred
	x.cluster.invoke = func(ctx *im.Context, _ uint32, _ *tlv.Reader) (im.Response, error) {
		d = ctx.Defer()
		return im.Response{}, nil
	}
	resp, send, err := x.server.Invoke(&im.Context{Subject: x.server.Subject(x.devSession(t))},
		im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdPlain, nil)}})
	if err != nil || !send || d != nil || resp.InvokeResponses[0].Status.Status.Status != im.Success {
		t.Fatalf("%+v %v %v", resp, err, d)
	}
	d.Complete(im.Response{}, nil) // nil handle: harmless
}

// A timed invoke may wait too: the timeout bounds only the arrival of the request (8.8.2).
func TestSpecDeferredTimedInvoke(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	c := x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 100}))
	x.w.Run(time.Millisecond)
	c.Send(im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{TimedRequest: true, InvokeRequests: []im.CommandData{cmd(1, cmdTimed, nil)}}))
	x.w.Run(time.Second) // well past the 100 ms
	(*ds)[0].Complete(im.Response{}, nil)
	x.w.Run(time.Millisecond)
	if r := invokeResponse(t, c); r.InvokeResponses[0].Status.Status.Status != im.Success {
		t.Fatalf("%+v", r)
	}
}

// A wildcard endpoint in a unicast Invoke (8.9.4.2: provisional) is INVALID_ACTION for
// the whole request and runs nothing, as in CHIP (CommandHandlerImpl: GetConcreteCommandPath).
// Before, the command ran on every endpoint that had the cluster.
func TestSpecInvokeWildcardEndpointRefused(t *testing.T) {
	x := newIMWorld(t)
	second := x.model.add(2, &mockCluster{info: x.cluster.info})
	runs := 0
	count := func(*im.Context, uint32, *tlv.Reader) (im.Response, error) { runs++; return im.Response{}, nil }
	x.cluster.invoke, second.invoke = count, count
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{InvokeRequests: []im.CommandData{
		{Path: im.CommandPath{Cluster: dm.Some[uint32](testCluster), Command: dm.Some[uint32](cmdPlain)}}}}))
	x.w.Run(time.Millisecond)
	if runs != 0 || x.server.PendingInvokes() != 0 {
		t.Fatalf("%d commands ran", runs)
	}
	if m := c.Last(); m.Opcode != im.OpStatusResponse {
		t.Fatalf("opcode %#x", m.Opcode)
	} else if st, _ := im.DecodeStatusResponse(m.Payload); st.Status != im.InvalidAction {
		t.Fatalf("%v", st.Status)
	}
}

// SuppressResponse: the server still waits, then sends nothing (8.8.3.2).
func TestSpecDeferredSuppressResponse(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{SuppressResponse: true,
		InvokeRequests: []im.CommandData{cmd(1, cmdPlain, nil)}}))
	x.w.Run(time.Millisecond)
	if x.server.PendingInvokes() != 1 {
		t.Fatal("not pending")
	}
	(*ds)[0].Complete(im.Response{}, nil)
	x.w.Run(time.Second)
	if len(c.Got) != 0 || x.server.PendingInvokes() != 0 || x.dev.Ex.Count() != 0 {
		t.Fatalf("got %d, exchanges %d", len(c.Got), x.dev.Ex.Count())
	}
}

// Waiting invokes are bounded per session; past it an Invoke Request is answered BUSY
// before it runs (8.2.5.3 step 4.c). A message on a waiting exchange is INVALID_ACTION
// and ends it (8.2.5.3).
func TestSpecPendingInvokesBounded(t *testing.T) {
	x := newIMWorld(t)
	ds := x.deferAll()
	var calls []*stacktest.Call
	for range im.DefaultMaxPendingInvokesPerSession {
		calls = append(calls, x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t)))
	}
	x.w.Run(time.Millisecond)
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
	x.w.Run(time.Millisecond)
	if lastStatus(t, c) != im.Busy || len(*ds) != im.DefaultMaxPendingInvokesPerSession {
		t.Fatalf("%d commands ran", len(*ds))
	}
	calls[0].Send(im.OpStatusResponse, mustEncode(t, im.StatusResponse{Status: im.Success}))
	x.w.Run(time.Millisecond)
	if lastStatus(t, calls[0]) != im.InvalidAction || x.server.PendingInvokes() != im.DefaultMaxPendingInvokesPerSession-1 {
		t.Fatalf("pending %d", x.server.PendingInvokes())
	}
	(*ds)[0].Complete(im.Response{}, nil) // its exchange is gone
	c = x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t))
	x.w.Run(time.Millisecond)
	if len(c.Got) != 0 || x.server.PendingInvokes() != im.DefaultMaxPendingInvokesPerSession {
		t.Fatalf("room not reused: %d pending", x.server.PendingInvokes())
	}
	x.w.Run(time.Minute)
	if x.server.PendingInvokes() != 0 || len(x.w.Clock.Pending()) != 0 {
		t.Fatal("deadlines did not end them")
	}
}

// pendingWorld is an IM server with sessions bound to fabrics (PASE sessions given a
// fabric, as after AddNOC), and fabrics counted by the server.
func pendingWorld(t *testing.T, fabrics int, sessions ...uint8) (*imWorld, []*session.Secure, *[]*im.Deferred) {
	w := stacktest.New(t)
	x := &imWorld{w: w, ctrl: w.Node("fe80::c"), dev: w.Node("fe80::d")}
	x.model, x.cluster = testModel()
	x.server = im.NewServer(im.Config{Exchanges: x.dev.Ex, Clock: w.Clock, Model: x.model, Fabrics: func() int { return fabrics }})
	var out []*session.Secure
	for _, f := range sessions {
		if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
			Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
			t.Fatal(err)
		}
		s, err := w.Pair(x.ctrl, x.dev, stacktest.Passcode)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.dev.SM.Find(s.PeerSessionID()).BindFabric(f); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return x, out, x.deferAll()
}

// fill sends n deferred invokes on s and returns how many were answered BUSY.
func (x *imWorld) fill(t *testing.T, s *session.Secure, n int) (busy int) {
	for range n {
		c := x.ctrl.Request(s, im.OpInvokeRequest, plainInvoke(t))
		x.w.Run(time.Millisecond)
		if len(c.Got) > 0 && lastStatus(t, c) == im.Busy {
			busy++
		}
	}
	return busy
}

// The node-wide cap: four sessions of one fabric, 8 each, hold 32; the 33rd is BUSY.
func TestSpecPendingInvokesGlobalCap(t *testing.T) {
	x, ss, ds := pendingWorld(t, 1, 1, 1, 1, 1, 1)
	for _, s := range ss[:4] {
		if b := x.fill(t, s, im.DefaultMaxPendingInvokesPerSession); b != 0 {
			t.Fatalf("%d BUSY under the cap", b)
		}
	}
	if b := x.fill(t, ss[4], 1); b != 1 || len(*ds) != im.DefaultMaxPendingInvokes || x.server.PendingInvokes() != im.DefaultMaxPendingInvokes {
		t.Fatalf("33rd: busy %d, %d ran", b, len(*ds))
	}
}

// With two fabrics one takes at most half the slots; the other still gets one.
func TestSpecPendingInvokesFabricShare(t *testing.T) {
	x, ss, ds := pendingWorld(t, 2, 1, 1, 1, 1, 2)
	busy := 0
	for _, s := range ss[:4] {
		busy += x.fill(t, s, im.DefaultMaxPendingInvokesPerSession)
	}
	if share := im.DefaultMaxPendingInvokes / 2; busy != im.DefaultMaxPendingInvokes-share || len(*ds) != share {
		t.Fatalf("fabric 1: %d BUSY, %d ran, want %d ran", busy, len(*ds), share)
	}
	if b := x.fill(t, ss[4], 1); b != 0 {
		t.Fatal("fabric 2 refused")
	}
}

// FuzzDeferredInvoke drives deferred invokes over a real exchange in any order: invokes
// (plain or timed-out ones), completions with success or failure (twice too), time, the
// client closing or answering a waiting exchange, lost packets, a server shutdown. Nothing
// may panic, the pending invokes stay within their caps, and in the end none is left.
func FuzzDeferredInvoke(f *testing.F) {
	f.Add([]byte{0, 1, 2, 0, 3, 4, 5, 6, 7})
	f.Add([]byte{0, 0, 0, 0, 0, 2, 2, 8, 1})
	f.Add([]byte{0, 6, 1, 6, 4, 0, 5, 2, 3})
	f.Fuzz(func(t *testing.T, script []byte) {
		if len(script) > 64 {
			return
		}
		x := newIMWorld(t)
		ds := x.deferAll()
		var calls []*stacktest.Call
		closed := map[*stacktest.Call]bool{}
		drop, dropped := false, false // the test client cannot send while its last message is unacknowledged
		x.w.Net.Drop = func(transport.Packet) bool { return drop }
		for i, op := range script {
			pick := int(op>>4) + i
			switch op % 9 {
			case 0:
				calls = append(calls, x.ctrl.Request(x.sess, im.OpInvokeRequest, plainInvoke(t)))
			case 1:
				if len(*ds) > 0 {
					(*ds)[pick%len(*ds)].Complete(im.Response{}, nil)
				}
			case 2:
				if len(*ds) > 0 {
					(*ds)[pick%len(*ds)].Complete(im.Response{}, im.Failure)
				}
			case 3:
				x.w.Run(time.Duration(op) * 100 * time.Millisecond)
			case 4:
				if len(calls) > 0 {
					c := calls[pick%len(calls)]
					c.Close()
					closed[c] = true
				}
			case 5:
				if len(calls) > 0 { // a message on a waiting exchange (INVALID_ACTION ends it)
					if c := calls[pick%len(calls)]; !closed[c] && len(c.Got) == 0 && !dropped {
						c.Send(im.OpStatusResponse, mustEncode(t, im.StatusResponse{Status: im.Success}))
					}
				}
			case 6:
				drop, dropped = !drop, true
			case 7:
				x.w.Run(im.DefaultInvokeTimeout)
			case 8:
				x.server.CancelInvokes()
			}
			x.w.Run(time.Millisecond)
			if n := x.server.PendingInvokes(); n > im.DefaultMaxPendingInvokesPerSession {
				t.Fatalf("%d invokes pending on one session", n)
			}
		}
		drop = false
		x.w.Run(time.Minute)
		if n := x.server.PendingInvokes(); n != 0 {
			t.Fatalf("%d invokes left", n)
		}
	})
}

package node_test

// The Dimmable Light answers a command after its output callback (decisions of
// 14.12.2026, docs/notes/app-api.md): SUCCESS when it returns nil, FAILURE when it
// fails, TIMEOUT when it does not return within im.DefaultInvokeTimeout; a failed
// value is reverted and subscribers see it.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// slowRig holds the application callbacks in a queue until the test runs them.
type slowRig struct {
	*lightRig
	work     []func()
	onErr    error
	levelErr error
}

func newSlowRig(t *testing.T) *slowRig {
	s := &slowRig{lightRig: &lightRig{}}
	l := s.lightRig
	l.rig = newRigWith(t, func(n *node.Node) {
		env := n.Env(1)
		env.Go = func(f func()) { s.work = append(s.work, f) }
		env.Post = func(f func()) { f() }
		l.light = devices.NewDimmableLight(env, devices.LightConfig{
			SetOn:    func(on bool) error { l.on = append(l.on, on); return s.onErr },
			SetLevel: func(v uint8) error { l.levels = append(l.levels, v); return s.levelErr },
			Identify: func(bool) error { return nil },
			Effect:   func(identify.Effect) error { return nil },
			On:       true,
		})
		if err := n.Add(l.light.Endpoint); err != nil {
			t.Fatal(err)
		}
	})
	s.run()
	l.commission()
	l.connect()
	var done gc.CommissioningCompleteResponse
	l.response(l.invoke(l.cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	return s
}

// run lets the application finish the work handed to it, and delivers the results.
func (s *slowRig) run() {
	for len(s.work) > 0 {
		f := s.work[0]
		s.work = s.work[1:]
		f()
	}
	s.w.Net.Flush()
}

// send invokes a command on endpoint 1 without waiting for the response.
func (s *slowRig) send(cluster, cmd uint32, fields any) *stacktest.Call {
	s.t.Helper()
	if fields == nil {
		fields = emptyFields{}
	}
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(1, cluster, cmd), Fields: encode(s.t, fields.(interface {
		im.Encoder
	}))}}}
	b, err := req.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	c := s.ctrl.Request(s.cs, im.OpInvokeRequest, b)
	s.w.Net.Flush()
	return c
}

func callStatus(t *testing.T, c *stacktest.Call) im.Status {
	t.Helper()
	if len(c.Got) != 1 {
		t.Fatalf("%d messages", len(c.Got))
	}
	r, err := im.DecodeInvokeResponse(c.Last().Payload)
	if err != nil || len(r.InvokeResponses) != 1 || r.InvokeResponses[0].Status == nil {
		t.Fatalf("%+v %v", r, err)
	}
	return r.InvokeResponses[0].Status.Status.Status
}

// noLeaks checks that nothing waits and no exchange is left once the clients closed theirs.
func (s *slowRig) noLeaks(calls ...*stacktest.Call) {
	s.t.Helper()
	for _, c := range calls {
		c.Close()
	}
	s.wait(time.Second)
	if n := s.devN.PendingInvokes(); n != 0 || len(s.work) != 0 {
		s.t.Fatalf("%d invokes and %d callbacks pending", n, len(s.work))
	}
	if n := s.devN.Exchanges(); n != 0 {
		s.t.Fatalf("%d exchanges left", n)
	}
}

// A slow callback: the request is acknowledged at once, SUCCESS comes after it returns.
func TestDeferredSlowCallback(t *testing.T) {
	s := newSlowRig(t)
	devSent := 0
	s.w.Net.Drop = func(p transport.Packet) bool {
		if p.From == s.dev.Addr {
			devSent++
		}
		return false
	}
	c := s.send(oo.ID, uint32(oo.CommandOff), nil)
	s.w.Net.Flush()
	if devSent != 1 || len(c.Got) != 0 {
		t.Fatalf("device sent %d packets, client got %d messages before the callback", devSent, len(c.Got))
	}
	s.w.Net.Drop = nil
	s.wait(2 * time.Second)
	if len(c.Got) != 0 || s.devN.PendingInvokes() != 1 {
		t.Fatal("answered before the callback")
	}
	s.run()
	if st := callStatus(t, c); st != im.Success || s.isOn() {
		t.Fatalf("%v, on %v", st, s.isOn())
	}
	s.noLeaks(c)
}

// A failing callback: FAILURE, and OnOff goes back; a subscriber sees both changes.
func TestDeferredFailureReverts(t *testing.T) {
	s := newSlowRig(t)
	sub := s.subscribe(0, 60, attr(1, oo.ID, uint32(oo.AttributeOnOff)))
	sub.take()
	s.onErr = errors.New("CLU212345678.DOU0001: no answer")
	c := s.send(oo.ID, uint32(oo.CommandOff), nil)
	s.wait(100 * time.Millisecond)
	if on := onOffValues(t, attrReports(sub.take())); len(on) != 1 || on[0] {
		t.Fatalf("before the callback: %v", on)
	}
	s.run()
	s.wait(100 * time.Millisecond)
	if st := callStatus(t, c); st != im.Failure {
		t.Fatal(st)
	}
	if on := onOffValues(t, attrReports(sub.take())); len(on) != 1 || !on[0] || !s.isOn() {
		t.Fatalf("revert not reported: %v", on)
	}
	s.noLeaks(c)
}

// No answer from the application within the deadline: TIMEOUT. A failure after it
// still reverts.
func TestDeferredTimeout(t *testing.T) {
	s := newSlowRig(t)
	c := s.send(oo.ID, uint32(oo.CommandOff), nil)
	s.wait(im.DefaultInvokeTimeout + time.Second)
	if st := callStatus(t, c); st != im.Timeout {
		t.Fatal(st)
	}
	s.onErr = errors.New("late failure")
	s.run()
	if !s.isOn() {
		t.Fatal("late failure not reverted")
	}
	s.noLeaks(c)
}

// Two level commands while the dimmer is busy: the second value replaces the first in
// the driver, the callback gets only the latest, and both commands are answered with
// its outcome. On failure both get FAILURE and the level returns to the confirmed one.
func TestDeferredCoalesced(t *testing.T) {
	for _, fail := range []bool{false, true} {
		s := newSlowRig(t)
		before := s.u(lc.ID, uint32(lc.AttributeCurrentLevel))
		s.levels = nil
		if fail {
			s.levelErr = errors.New("dimmer busy")
		}
		c1 := s.send(lc.ID, uint32(lc.CommandMoveToLevel), mtl(100, 0, 0, 0))
		c2 := s.send(lc.ID, uint32(lc.CommandMoveToLevel), mtl(200, 0, 0, 0))
		if len(c1.Got)+len(c2.Got) != 0 {
			t.Fatal("answered before the callback")
		}
		s.run()
		want, level := im.Success, uint64(200)
		if fail {
			want, level = im.Failure, before
		}
		if st1, st2 := callStatus(t, c1), callStatus(t, c2); st1 != want || st2 != want {
			t.Fatalf("fail %v: %v %v", fail, st1, st2)
		}
		if len(s.levels) != 1 || s.levels[0] != 200 || s.u(lc.ID, uint32(lc.AttributeCurrentLevel)) != level {
			t.Fatalf("fail %v: callbacks %v, level %d", fail, s.levels, s.u(lc.ID, uint32(lc.AttributeCurrentLevel)))
		}
		s.noLeaks(c1, c2)
	}
}

// A transition is answered at its start; a failing step stops it and reverts.
func TestDeferredTransition(t *testing.T) {
	s := newSlowRig(t)
	s.ok("move", callStatus(t, s.send(lc.ID, uint32(lc.CommandMoveToLevel), mtl(100, 20, 0, 0))))
	s.wait(time.Second)
	s.run()
	mid := s.u(lc.ID, uint32(lc.AttributeCurrentLevel))
	if mid == 100 || mid == 254 {
		t.Fatalf("level %d after 1 s of 2 s", mid)
	}
	s.levelErr = errors.New("dimmer gone")
	s.wait(200 * time.Millisecond)
	s.run()
	if got := s.u(lc.ID, uint32(lc.AttributeCurrentLevel)); got != mid || s.light.Level.TransitionActive() {
		t.Fatalf("level %d (confirmed %d), transition active %v", got, mid, s.light.Level.TransitionActive())
	}
	s.noLeaks()
}

// Report still ignores echoes of values sent, and a Report during a failing call wins.
func TestDeferredReport(t *testing.T) {
	s := newSlowRig(t)
	c := s.send(lc.ID, uint32(lc.CommandMoveToLevel), mtl(120, 0, 0, 0))
	if err := s.light.Level.Report(120); err != nil { // the dimmer's echo
		t.Fatal(err)
	}
	s.run()
	if st := callStatus(t, c); st != im.Success || s.u(lc.ID, uint32(lc.AttributeCurrentLevel)) != 120 {
		t.Fatal(st)
	}
	s.levelErr = errors.New("no answer")
	c2 := s.send(lc.ID, uint32(lc.CommandMoveToLevel), mtl(60, 0, 0, 0))
	if err := s.light.Level.Report(90); err != nil { // the wall dimmer moved meanwhile
		t.Fatal(err)
	}
	s.run()
	if st := callStatus(t, c2); st != im.Failure || s.u(lc.ID, uint32(lc.AttributeCurrentLevel)) != 90 {
		t.Fatalf("%v, level %d", st, s.u(lc.ID, uint32(lc.AttributeCurrentLevel)))
	}
	s.noLeaks(c, c2)
}

package node_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/bridge"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
)

// A scene of 8 bridged lights sent at once from one hub session, over outputs taking
// most of a second, is answered SUCCESS for every light with the default limits.
func TestSceneOfEightDeferredInvokes(t *testing.T) {
	s, calls := sendScene(t, 8)
	for i, c := range calls {
		if len(c.Got) != 0 {
			st, _ := im.DecodeStatusResponse(c.Last().Payload)
			t.Fatalf("light %d answered before its output ran: %v", i+1, st.Status)
		}
	}
	if n := s.devN.PendingInvokes(); n != len(calls) {
		t.Fatalf("%d invokes waiting, want %d", n, len(calls))
	}
	s.w.Clock.Advance(900 * time.Millisecond) // the outputs switch
	s.run()
	for i, c := range calls {
		if st := callStatus(t, c); st != im.Success {
			t.Fatalf("light %d: %v", i+1, st)
		}
	}
	s.noLeaks(calls...)
}

// node.Config sets the limits: with 4 per session the fifth light is BUSY at once.
func TestPendingInvokesPerSessionConfig(t *testing.T) {
	s, calls := sendScene(t, 8, func(c *node.Config) { c.MaxPendingInvokesPerSession = 4 })
	for i, c := range calls {
		if busy := len(c.Got) == 1; busy != (i >= 4) {
			t.Fatalf("light %d: answered at once %v", i+1, busy)
		}
	}
	if st, _ := im.DecodeStatusResponse(calls[4].Last().Payload); st.Status != im.Busy {
		t.Fatalf("light 5: %v", st.Status)
	}
	s.w.Clock.Advance(900 * time.Millisecond)
	s.run()
	s.noLeaks(calls...)
}

// Raised limits size the exchange pool to match: the 21st invoke on a session holding
// 20 is answered BUSY, not dropped for want of an exchange.
func TestPendingInvokesRaisedLimits(t *testing.T) {
	s, calls := sendScene(t, 21, func(c *node.Config) { c.MaxPendingInvokesPerSession, c.MaxPendingInvokes = 20, 40 })
	for i, c := range calls[:20] {
		if len(c.Got) != 0 {
			t.Fatalf("invoke %d answered before its output ran", i+1)
		}
	}
	if len(calls[20].Got) != 1 {
		t.Fatal("21st invoke not answered")
	}
	if st, _ := im.DecodeStatusResponse(calls[20].Last().Payload); st.Status != im.Busy {
		t.Fatalf("21st: %v", st.Status)
	}
	s.w.Clock.Advance(900 * time.Millisecond)
	s.run()
	for i, c := range calls[:20] {
		if st := callStatus(t, c); st != im.Success {
			t.Fatalf("invoke %d: %v", i+1, st)
		}
	}
	s.noLeaks(calls...)
}

// A negative limit would answer every invoke BUSY (commissioning too): refused.
func TestInvokeLimitsNegativeRefused(t *testing.T) {
	for _, set := range []func(*node.Config){
		func(c *node.Config) { c.MaxPendingInvokes = -1 },
		func(c *node.Config) { c.MaxPendingInvokesPerSession = -1 },
		func(c *node.Config) { c.InvokeTimeout = -time.Second },
	} {
		cfg := newRig(t).devCfg
		set(&cfg)
		if _, err := node.New(cfg); err == nil {
			t.Fatalf("accepted: %+v %+v %v", cfg.MaxPendingInvokes, cfg.MaxPendingInvokesPerSession, cfg.InvokeTimeout)
		}
	}
}

// sendScene commissions a bridge of 8 lights whose outputs wait in s.work and sends
// n commands on one CASE session: Off to every light, then Toggle round the lights.
func sendScene(t *testing.T, n int, opts ...func(*node.Config)) (*slowRig, []*stacktest.Call) {
	const lights = 8
	s := &slowRig{lightRig: &lightRig{}}
	l := s.lightRig
	var plugs []*devices.OnOff
	l.rig = newRigWith(t, func(n *node.Node) {
		br, err := bridge.New(n, bridge.Config{})
		if err != nil {
			t.Fatal(err)
		}
		for i := range lights {
			uid := fmt.Sprintf("CLU212345678.DOU%04d", i+1)
			env, err := br.Env(uid)
			if err != nil {
				t.Fatal(err)
			}
			env.Go = func(f func()) { s.work = append(s.work, f) }
			env.Post = inline
			p := devices.NewOnOffLight(env, devices.OnOffConfig{On: true, SetOn: func(bool) error { return nil }})
			if _, err := br.Add(bridge.Device{UniqueID: uid, Name: uid[13:]}, p.Endpoint); err != nil {
				t.Fatal(err)
			}
			plugs = append(plugs, p)
		}
	}, opts...)
	s.run()
	s.cs = s.commissioned()

	var calls []*stacktest.Call
	for i := range n {
		p, cmd := plugs[i%lights], oo.CommandOff
		if i >= lights {
			cmd = oo.CommandToggle
		}
		req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(p.ID, oo.ID, uint32(cmd)),
			Fields: encode(t, emptyFields{})}}}
		b, _ := req.Encode()
		calls = append(calls, s.ctrl.Request(s.cs, im.OpInvokeRequest, b))
	}
	s.w.Net.Flush()
	return s, calls
}

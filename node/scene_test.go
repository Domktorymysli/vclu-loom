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
	s, calls := sendScene(t)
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
	s, calls := sendScene(t, func(c *node.Config) { c.MaxPendingInvokesPerSession = 4 })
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

// sendScene commissions a bridge of 8 lights whose outputs wait in s.work and sends
// Off to every light on one CASE session.
func sendScene(t *testing.T, opts ...func(*node.Config)) (*slowRig, []*stacktest.Call) {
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
	for _, p := range plugs {
		req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(p.ID, oo.ID, uint32(oo.CommandOff)),
			Fields: encode(t, emptyFields{})}}}
		b, _ := req.Encode()
		calls = append(calls, s.ctrl.Request(s.cs, im.OpInvokeRequest, b))
	}
	s.w.Net.Flush()
	return s, calls
}

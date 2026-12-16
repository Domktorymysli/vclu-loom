package node_test

// Bridged devices answer commands like a native light (deferred responses, decisions of
// 14.12.2026 in docs/notes/app-api.md): after the callback, FAILURE and a revert when it
// fails; a device the bridge reports unreachable gets FAILURE at once.

import (
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/bridge"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
)

const plugUID = "CLU212345678.DOU0001"

// slowBridge has one bridged plug (endpoint 2) whose callbacks wait in a queue.
type slowBridge struct {
	*slowRig
	br   *bridge.Bridge
	plug *devices.OnOff
	sent []bool
}

func newSlowBridge(t *testing.T) *slowBridge {
	s := &slowBridge{slowRig: &slowRig{lightRig: &lightRig{}}}
	l := s.lightRig
	l.rig = newRigWith(t, func(n *node.Node) {
		var err error
		if s.br, err = bridge.New(n, bridge.Config{}); err != nil {
			t.Fatal(err)
		}
		env, err := s.br.Env(plugUID)
		if err != nil {
			t.Fatal(err)
		}
		env.Go = func(f func()) { s.work = append(s.work, f) }
		env.Post = inline
		s.plug = devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{On: true,
			SetOn: func(on bool) error { s.sent = append(s.sent, on); return s.onErr }})
		if _, err := s.br.Add(bridge.Device{UniqueID: plugUID, Name: "Socket"}, s.plug.Endpoint); err != nil {
			t.Fatal(err)
		}
	})
	s.run()
	s.cs = s.commissioned()
	return s
}

// send invokes a command on the plug without waiting for the response.
func (s *slowBridge) send(cmd uint32) *stacktest.Call {
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(2, oo.ID, cmd), Fields: encode(s.t, emptyFields{})}}}
	b, _ := req.Encode()
	c := s.ctrl.Request(s.cs, im.OpInvokeRequest, b)
	s.w.Net.Flush()
	return c
}

// The plug behind the bridge answers after its callback returned.
func TestBridgeDeferredAnswer(t *testing.T) {
	s := newSlowBridge(t)
	c := s.send(uint32(oo.CommandOff))
	if len(c.Got) != 0 || s.devN.PendingInvokes() != 1 {
		t.Fatalf("answered before the callback (%d messages)", len(c.Got))
	}
	s.run()
	if st := callStatus(t, c); st != im.Success || s.plug.OnOff.OnOff() {
		t.Fatalf("%v, on %v", st, s.plug.OnOff.OnOff())
	}
	s.noLeaks(c)
}

// A failing callback: FAILURE and OnOff back to the confirmed value.
func TestBridgeDeferredFailureReverts(t *testing.T) {
	s := newSlowBridge(t)
	s.onErr = errors.New("CLU212345678: no answer")
	c := s.send(uint32(oo.CommandOff))
	if s.plug.OnOff.OnOff() {
		t.Fatal("Off not applied while waiting")
	}
	s.run()
	if st := callStatus(t, c); st != im.Failure || !s.plug.OnOff.OnOff() {
		t.Fatalf("%v, on %v (want FAILURE and the revert to on)", st, s.plug.OnOff.OnOff())
	}
	s.noLeaks(c)
}

// Reachable false: FAILURE at once, the callback is not called and OnOff stays; once
// reachable again the command goes through.
func TestBridgeUnreachableFails(t *testing.T) {
	s := newSlowBridge(t)
	if err := s.br.SetReachable(plugUID, false); err != nil {
		t.Fatal(err)
	}
	s.sent = nil
	c := s.send(uint32(oo.CommandOff))
	if st := callStatus(t, c); st != im.Failure || len(s.work) != 0 || len(s.sent) != 0 || !s.plug.OnOff.OnOff() {
		t.Fatalf("%v, %d callbacks queued, on %v", st, len(s.work), s.plug.OnOff.OnOff())
	}
	s.noLeaks(c)
	_ = s.br.SetReachable(plugUID, true)
	c = s.send(uint32(oo.CommandOff))
	s.run()
	if st := callStatus(t, c); st != im.Success || s.plug.OnOff.OnOff() {
		t.Fatalf("reachable again: %v", st)
	}
	s.noLeaks(c)
}

// A device removed while its callback waits: the callback does not run and the
// command gets FAILURE (review 2026-12-16).
func TestBridgeRemoveDropsQueuedCallback(t *testing.T) {
	s := newSlowBridge(t)
	s.sent = nil
	c := s.send(uint32(oo.CommandOff))
	if err := s.br.Remove(plugUID); err != nil {
		t.Fatal(err)
	}
	s.run()
	if len(s.sent) != 0 {
		t.Fatalf("callback ran after Remove: %v", s.sent)
	}
	if st := callStatus(t, c); st != im.Failure {
		t.Fatalf("%v, want FAILURE", st)
	}
	s.noLeaks(c)
}

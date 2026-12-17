package node_test

// A bridged window covering over the whole stack (vclu's case): callbacks held in a queue
// until the test runs them, as a CLU that answers late or not at all.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
	"github.com/Domktorymysli/vclu-loom/bridge"
	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const coverUID = "CLU212345678.ROL0001"

type slowCover struct {
	*slowRig
	br    *bridge.Bridge
	cover *devices.WindowCovering
	ep    uint16
	lifts []uint16
	stops int
	err   error
	pos0  dm.Nullable[uint16] // the position the application reports after Add; null: none
}

func newSlowCover(t *testing.T) *slowCover {
	s := &slowCover{slowRig: &slowRig{lightRig: &lightRig{}}, pos0: dm.NonNull[uint16](2000)}
	s.rig = newRigWith(t, func(n *node.Node) {
		var err error
		if s.br, err = bridge.New(n, bridge.Config{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.br.Env("CLU212345678.DOU0001"); err != nil { // another device first
			t.Fatal(err)
		}
		env, err := s.br.Env(coverUID)
		if err != nil {
			t.Fatal(err)
		}
		env.Go = func(f func()) { s.work = append(s.work, f) }
		env.Post = inline
		s.cover, err = devices.NewWindowCovering(env, devices.WindowCoveringConfig{
			GoToLift: func(p uint16) error { s.lifts = append(s.lifts, p); return s.err },
			Stop:     func() error { s.stops++; return s.err },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.br.Add(bridge.Device{UniqueID: coverUID, Name: "Living room"}, s.cover.Endpoint); err != nil {
			t.Fatal(err)
		}
		s.ep = s.cover.ID
		if p, ok := s.pos0.Get(); ok {
			_ = s.cover.Covering.ReportLift(p)
			_ = s.cover.Covering.ReportMotion(windowcovering.Stopped, windowcovering.Stopped)
		}
	})
	s.run()
	s.cs = s.commissioned()
	return s
}

func (s *slowCover) send(cmd wc.CommandID, f im.Encoder) *stacktest.Call {
	if f == nil {
		f = emptyFields{}
	}
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(s.ep, wc.ID, uint32(cmd)), Fields: encode(s.t, f)}}}
	b, _ := req.Encode()
	c := s.ctrl.Request(s.cs, im.OpInvokeRequest, b)
	s.w.Net.Flush()
	return c
}

func (s *slowCover) attr(a wc.AttributeID) tlv.Value { return s.get(s.ep, wc.ID, uint32(a)) }

func (s *slowCover) state(t *testing.T, target, status uint64) {
	t.Helper()
	if v := s.attr(tgtLift); v.Uint != target || v.Kind != tlv.KindUint {
		t.Errorf("target %+v, want %d", v, target)
	}
	if v := s.attr(opStatus).Uint; v != status {
		t.Errorf("OperationalStatus %d, want %d", v, status)
	}
}

// The answer waits for the CLU; the cover shows the move at once.
func TestBridgedCoverDeferredAnswer(t *testing.T) {
	s := newSlowCover(t)
	c := s.send(wc.CommandGoToLiftPercentage, goLift(8000))
	if len(c.Got) != 0 {
		t.Fatal("answered before the callback")
	}
	s.state(t, 8000, 10) // closing: global 2, lift 2<<2
	s.run()
	if st := callStatus(t, c); st != im.Success || len(s.lifts) != 1 || s.lifts[0] != 8000 {
		t.Fatalf("%v %v", st, s.lifts)
	}
	s.noLeaks(c)
}

// A second command while the first waits: the CLU gets only the newer position and both
// commands are answered with its outcome.
func TestBridgedCoverCommandWhileWaiting(t *testing.T) {
	s := newSlowCover(t)
	c1 := s.send(wc.CommandGoToLiftPercentage, goLift(8000))
	c2 := s.send(wc.CommandUpOrOpen, nil)
	s.state(t, 0, 5)
	s.run()
	if st1, st2 := callStatus(t, c1), callStatus(t, c2); st1 != im.Success || st2 != im.Success {
		t.Fatalf("%v %v", st1, st2)
	}
	if len(s.lifts) != 1 || s.lifts[0] != 0 {
		t.Errorf("callbacks %v, want only the latest (0)", s.lifts)
	}
	s.noLeaks(c1, c2)
}

// A failing CLU: FAILURE, and the target and OperationalStatus back to the cover at rest.
func TestBridgedCoverFailureReverts(t *testing.T) {
	s := newSlowCover(t)
	s.err = errors.New("CLU212345678: no answer")
	c := s.send(wc.CommandDownOrClose, nil)
	s.state(t, 10000, 10)
	s.run()
	if st := callStatus(t, c); st != im.Failure {
		t.Fatalf("%v", st)
	}
	s.state(t, 2000, 0)
	s.noLeaks(c)
}

// No answer within the invoke deadline: TIMEOUT; a failure after it still reverts.
func TestBridgedCoverLateAnswer(t *testing.T) {
	s := newSlowCover(t)
	c := s.send(wc.CommandGoToLiftPercentage, goLift(500))
	s.wait(im.DefaultInvokeTimeout + time.Second)
	if st := callStatus(t, c); st != im.Timeout {
		t.Fatalf("%v", st)
	}
	s.state(t, 500, 5)
	s.err = errors.New("late failure")
	s.run()
	s.state(t, 2000, 0)
	s.noLeaks(c)
}

// Reachable false: FAILURE at once, no callback, nothing moves; reachable again works.
func TestBridgedCoverUnreachable(t *testing.T) {
	s := newSlowCover(t)
	if err := s.br.SetReachable(coverUID, false); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []wc.CommandID{wc.CommandUpOrOpen, wc.CommandStopMotion} {
		c := s.send(cmd, nil)
		if st := callStatus(t, c); st != im.Failure || len(s.work) != 0 || len(s.lifts)+s.stops != 0 {
			t.Fatalf("command %d: %v, %d queued, %v %d", cmd, st, len(s.work), s.lifts, s.stops)
		}
		s.noLeaks(c)
	}
	s.state(t, 2000, 0)
	_ = s.br.SetReachable(coverUID, true)
	c := s.send(wc.CommandStopMotion, nil)
	s.run()
	if st := callStatus(t, c); st != im.Success || s.stops != 1 {
		t.Fatalf("reachable again: %v %d", st, s.stops)
	}
	s.noLeaks(c)
}

// A restart over the same store: the cover keeps its endpoint (after another device) and
// its stored position, shown until the application reports; the target is that position
// (9.2.10 endpoint persistence; CurrentPosition*Percent100ths are non-volatile, 5.3.6).
func TestBridgedCoverRestart(t *testing.T) {
	s := newSlowCover(t)
	ep := s.ep
	c := s.send(wc.CommandGoToLiftPercentage, goLift(6000))
	s.run()
	_ = s.cover.Covering.ReportLift(6000)
	s.run()
	s.noLeaks(c)
	s.devN.Close()
	_ = s.conn.Close()
	s.pos0 = dm.Null[uint16]() // the CLU has not answered yet
	s.work = nil
	s.start()
	s.run()
	if s.ep != ep {
		t.Fatalf("endpoint %d after restart, was %d", s.ep, ep)
	}
	s.connect()
	if v := s.attr(curLift); v.Uint != 6000 {
		t.Errorf("CurrentPosition after restart %+v", v)
	}
	s.state(t, 6000, 0)
	if v := s.attr(pctLift); v.Uint != 60 {
		t.Errorf("percentage %+v", v)
	}
}

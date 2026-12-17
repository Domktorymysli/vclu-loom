package windowcovering

// Findings of the review of PR #5 (17.12.2026); each test fails without its fix.

import (
	"errors"
	"testing"

	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

// held is a server whose callbacks and reports wait until the test runs them.
type held struct {
	t       *testing.T
	s       *Server
	pending []func()
	err     error
	stopErr error
	rec     *et.Recorder
}

func newHeld(t *testing.T, f wc.Feature) *held {
	h := &held{t: t}
	env, _, rec := et.Env(nil)
	h.rec = rec
	env.Go = func(f func()) { h.pending = append(h.pending, f) }
	var err error
	h.s, err = New(env, Config{Features: f,
		GoToLift: func(uint16) error { return h.err }, GoToTilt: func(uint16) error { return h.err },
		Stop: func() error { return h.stopErr }})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// run runs the hand-offs in order: callbacks and reports.
func (h *held) run() {
	for len(h.pending) > 0 {
		f := h.pending[0]
		h.pending = h.pending[1:]
		f()
	}
}

// runLast runs the newest hand-off only (a report that overtakes a callback).
func (h *held) runLast() {
	f := h.pending[len(h.pending)-1]
	h.pending = h.pending[:len(h.pending)-1]
	f()
}

func (h *held) do(cmd wc.CommandID, req im.Encoder) error {
	h.t.Helper()
	_, err := et.Invoke(h.s, uint32(cmd), req)
	return err
}

func (h *held) at(liftPos uint16) {
	_ = h.s.ReportLift(liftPos)
	_ = h.s.ReportLiftMotion(Stopped)
	h.run()
}

// Finding 1: a stale "stopped" (sent before the motor started) arriving while GoToLift
// waits must not erase the commanded target, nor turn the next Closing into an end stop.
func TestStaleStoppedKeepsCommandedTarget(t *testing.T) {
	h := newHeld(t, lf|paLF)
	h.at(2000)
	if err := h.do(wc.CommandGoToLiftPercentage, lift(5000)); err != nil {
		t.Fatal(err)
	}
	_ = h.s.ReportMotion(Stopped, Stopped)
	h.runLast()
	_ = h.s.ReportLiftMotion(Closing)
	h.runLast()
	h.run() // the callback returns, then nothing else
	if !is(h.s.TargetLift(), 5000) || h.s.OperationalStatus() != op(Closing, Stopped) {
		t.Errorf("target %v status 0x%x, want 5000 closing", h.s.TargetLift(), h.s.OperationalStatus())
	}
	// After the callback the reports apply again.
	_ = h.s.ReportLiftMotion(Closing)
	_ = h.s.ReportLift(4000)
	_ = h.s.ReportLiftMotion(Stopped)
	h.run()
	if !is(h.s.TargetLift(), 4000) || h.s.OperationalStatus() != 0 {
		t.Errorf("stopped short: %v 0x%x", h.s.TargetLift(), h.s.OperationalStatus())
	}
}

// Finding 1: a motion report of one axis leaves the other alone.
func TestReportOneAxisMotion(t *testing.T) {
	h := newHeld(t, lf|paLF|tl|paTL)
	h.at(5000)
	_ = h.s.ReportTilt(5000)
	_ = h.s.ReportTiltMotion(Opening)
	h.run()
	_ = h.s.ReportLiftMotion(Closing)
	_ = h.s.ReportLiftMotion(Stopped)
	h.run()
	if h.s.OperationalStatus() != op(Stopped, Opening) || !is(h.s.TargetTilt(), Open) {
		t.Errorf("tilt lost its motion: 0x%x %v", h.s.OperationalStatus(), h.s.TargetTilt())
	}
}

// Finding 2: a GoTo that succeeds after StopMotion is not where a later failure goes back to.
func TestSuccessAfterStopIsNotRevertTarget(t *testing.T) {
	h := newHeld(t, lf|paLF)
	h.at(3000)
	if err := h.do(wc.CommandGoToLiftPercentage, lift(8000)); err != nil {
		t.Fatal(err)
	}
	if err := h.do(wc.CommandStopMotion, nil); err != nil {
		t.Fatal(err)
	}
	h.run() // the old GoTo and the stop both succeed
	h.err = errors.New("motor")
	if err := h.do(wc.CommandGoToLiftPercentage, lift(1000)); err != nil {
		t.Fatal(err)
	}
	h.run()
	if !is(h.s.TargetLift(), 3000) || h.s.OperationalStatus() != 0 {
		t.Errorf("target %v status 0x%x, want 3000 stopped", h.s.TargetLift(), h.s.OperationalStatus())
	}
}

// Finding 3: a failed command shows the covering where it is, not moving towards an old
// target nothing drives any more.
func TestRevertSettlesAtCurrent(t *testing.T) {
	h := newHeld(t, lf|paLF)
	h.at(2000)
	if err := h.do(wc.CommandGoToLiftPercentage, lift(6000)); err != nil {
		t.Fatal(err)
	}
	h.run()
	_ = h.s.ReportLift(4000) // stopped short, no motion report
	h.run()
	h.err = errors.New("motor")
	if err := h.do(wc.CommandGoToLiftPercentage, lift(1000)); err != nil {
		t.Fatal(err)
	}
	h.run()
	if !is(h.s.TargetLift(), 4000) {
		t.Errorf("target %v, want the current 4000", h.s.TargetLift())
	}
	if h.s.OperationalStatus() != 0 {
		t.Errorf("status 0x%x, want stopped", h.s.OperationalStatus())
	}
}

// Finding 4: without PositionAware the position attributes do not exist: a report neither
// marks them changed nor stores them, and a failed move only stops the motion.
func TestNoPositionWithoutPositionAware(t *testing.T) {
	h := newHeld(t, lf)
	_ = h.s.ReportLift(5000)
	h.run()
	h.err = errors.New("motor")
	if err := h.do(wc.CommandDownOrClose, nil); err != nil {
		t.Fatal(err)
	}
	h.run()
	for _, c := range h.rec.Changes {
		if c.Attribute == uint32(wc.AttributeCurrentPositionLiftPercent100ths) || c.Attribute == uint32(wc.AttributeTargetPositionLiftPercent100ths) {
			t.Errorf("change of a missing attribute: %+v", c)
		}
	}
	if _, err := h.s.Env.Storage().Get(h.s.Key(uint32(wc.AttributeCurrentPositionLiftPercent100ths))); err == nil {
		t.Error("missing attribute stored")
	}
	if h.s.OperationalStatus() != 0 {
		t.Errorf("status 0x%x after a failed move", h.s.OperationalStatus())
	}
}

// Finding 5: a failed StopMotion (the motor may still run) shows the motion reported
// before the stop again; a successful one stops everything.
func TestStopFailureRestoresMotion(t *testing.T) {
	h := newHeld(t, lf|paLF)
	h.at(1000)
	_ = h.s.ReportLiftMotion(Closing)
	_ = h.s.ReportLift(3000)
	h.run()
	h.stopErr = errors.New("CLU")
	if err := h.do(wc.CommandStopMotion, nil); err != nil {
		t.Fatal(err)
	}
	if h.s.OperationalStatus() != 0 {
		t.Fatalf("not stopped while waiting: 0x%x", h.s.OperationalStatus())
	}
	h.run()
	if h.s.OperationalStatus() != op(Closing, Stopped) || !is(h.s.TargetLift(), 3000) {
		t.Errorf("failed stop: 0x%x %v", h.s.OperationalStatus(), h.s.TargetLift())
	}
	h.stopErr = nil
	if err := h.do(wc.CommandStopMotion, nil); err != nil {
		t.Fatal(err)
	}
	h.run()
	if h.s.OperationalStatus() != 0 {
		t.Errorf("stop: 0x%x", h.s.OperationalStatus())
	}
}

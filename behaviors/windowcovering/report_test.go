package windowcovering

import (
	"errors"
	"testing"

	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func op(lift, tilt Motion) wc.OperationalStatusBitmap {
	g := lift
	if g == Stopped {
		g = tilt
	}
	return wc.OperationalStatusBitmap(g) | wc.OperationalStatusBitmap(lift)<<2 | wc.OperationalStatusBitmap(tilt)<<4
}

// A command moves the covering at once (CHIP's OperationalStatus from target and current);
// it stops when the reported position reaches the target.
func TestCommandMotionAndArrival(t *testing.T) {
	f := build(t, Config{Features: lf | paLF, Percentage: true}, nil, nil)
	_ = f.s.ReportLift(Closed)
	if err := f.invoke(wc.CommandUpOrOpen, nil); err != nil {
		t.Fatal(err)
	}
	if f.s.OperationalStatus() != op(Opening, Stopped) || f.m.lastLift != Open {
		t.Fatalf("status 0x%x, sent %d", f.s.OperationalStatus(), f.m.lastLift)
	}
	f.rec.Clear()
	_ = f.s.ReportLift(5050)
	if !f.rec.Dirty(wc.ID, uint32(wc.AttributeCurrentPositionLiftPercentage)) || f.s.OperationalStatus() != op(Opening, Stopped) {
		t.Errorf("midway: status 0x%x", f.s.OperationalStatus())
	}
	f.rec.Clear()
	_ = f.s.ReportLift(5001) // still 50 %
	if f.rec.Dirty(wc.ID, uint32(wc.AttributeCurrentPositionLiftPercentage)) {
		t.Error("percentage reported without a change")
	}
	if v, _ := f.read(wc.AttributeCurrentPositionLiftPercentage); v != 50 {
		t.Errorf("percentage %d", v)
	}
	_ = f.s.ReportLift(Open)
	if f.s.OperationalStatus() != 0 || !is(f.s.TargetLift(), Open) {
		t.Errorf("arrived: status 0x%x target %v", f.s.OperationalStatus(), f.s.TargetLift())
	}
}

// A covering moved at the wall: ReportMotion sets the direction and the end it moves to,
// Stopped makes the target the position where it stopped.
func TestReportMotionFromWallSwitch(t *testing.T) {
	f := newF(t, lf|paLF|tl|paTL)
	_ = f.s.ReportLift(4000)
	_ = f.s.ReportTilt(1000)
	if !is(f.s.TargetLift(), 4000) || !is(f.s.TargetTilt(), 1000) {
		t.Fatalf("at rest: target %v %v", f.s.TargetLift(), f.s.TargetTilt())
	}
	_ = f.s.ReportMotion(Closing, Stopped)
	if f.s.OperationalStatus() != op(Closing, Stopped) || !is(f.s.TargetLift(), Closed) || !is(f.s.TargetTilt(), 1000) {
		t.Errorf("closing: 0x%x %v", f.s.OperationalStatus(), f.s.TargetLift())
	}
	_ = f.s.ReportMotion(Stopped, Opening)
	if f.s.OperationalStatus() != op(Stopped, Opening) || !is(f.s.TargetLift(), 4000) || !is(f.s.TargetTilt(), Open) {
		t.Errorf("tilt opening: 0x%x %v %v", f.s.OperationalStatus(), f.s.TargetLift(), f.s.TargetTilt())
	}
	_ = f.s.ReportTilt(500)
	_ = f.s.ReportMotion(Stopped, Stopped)
	if f.s.OperationalStatus() != 0 || !is(f.s.TargetTilt(), 500) {
		t.Errorf("stopped: 0x%x %v", f.s.OperationalStatus(), f.s.TargetTilt())
	}
	// Moving towards a commanded target: the target stays.
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(6000)); err != nil {
		t.Fatal(err)
	}
	_ = f.s.ReportMotion(Closing, Stopped)
	if !is(f.s.TargetLift(), 6000) {
		t.Errorf("commanded target replaced: %v", f.s.TargetLift())
	}
	if err := f.s.ReportLift(Closed + 1); err == nil {
		t.Error("position over 10000 accepted")
	}
	if err := f.s.ReportMotion(3, Stopped); err == nil {
		t.Error("motion 3 accepted")
	}
}

// A failed move after StopMotion does not restart the movement it stopped.
func TestFailedMoveAfterStop(t *testing.T) {
	env, _, _ := et.Env(nil)
	var pending []func()
	env.Go = func(f func()) { pending = append(pending, f) } // callbacks wait until run
	fail := errors.New("motor")
	s, err := New(env, Config{GoToLift: func(uint16) error { return fail }, Stop: func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.ReportLift(3000)
	if _, err := et.Invoke(s, uint32(wc.CommandGoToLiftPercentage), lift(8000)); err != nil {
		t.Fatal(err)
	}
	if _, err := et.Invoke(s, uint32(wc.CommandStopMotion), nil); err != nil {
		t.Fatal(err)
	}
	for len(pending) > 0 {
		f := pending[0]
		pending = pending[1:]
		f()
	}
	if !is(s.TargetLift(), 3000) || s.OperationalStatus() != 0 {
		t.Errorf("target %v status 0x%x", s.TargetLift(), s.OperationalStatus())
	}
}

// Positions during a movement are written at most once per SaveDelay; the final one at once.
func TestPositionPersistence(t *testing.T) {
	store := storage.NewMemory()
	env, clk, _ := et.Env(store)
	s, _ := New(env, Config{GoToLift: func(uint16) error { return nil }})
	_ = s.ReportLift(0)
	if _, err := et.Invoke(s, uint32(wc.CommandGoToLiftPercentage), lift(9000)); err != nil {
		t.Fatal(err)
	}
	_ = s.ReportLift(1000)
	_ = s.ReportLift(2000)
	if v, _ := store.Get(s.Key(uint32(wc.AttributeCurrentPositionLiftPercent100ths))); v[0] != 0 || v[1] != 0 {
		t.Errorf("written during the movement: %v", v)
	}
	clk.Advance(endpoint.SaveDelay)
	if v, _ := store.Get(s.Key(uint32(wc.AttributeCurrentPositionLiftPercent100ths))); v[0] != 2000&0xFF {
		t.Errorf("not written after SaveDelay: %v", v)
	}
	_ = s.ReportLift(9000)
	env2, _, _ := et.Env(store)
	s2, _ := New(env2, Config{})
	if !is(s2.CurrentLift(), 9000) || !is(s2.TargetLift(), 9000) {
		t.Errorf("restart: %v %v", s2.CurrentLift(), s2.TargetLift())
	}
}

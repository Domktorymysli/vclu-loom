package windowcovering

// Edge cases beyond the CHIP unit tests; spec sections are of the Application Cluster
// Specification 1.6.1, 5.3 (numbers as cited by the 1.4.2 data model).

import (
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/access"
	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

// A new GoTo while the lift moves elsewhere: the target and the direction follow the
// newer command, and the motor gets the new position (5.3.7 GoToLiftPercentage, 5.3.6 OperationalStatus).
func TestCommandWhileMoving(t *testing.T) {
	f := newF(t, lf|paLF)
	_ = f.s.ReportLift(2000)
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(8000)); err != nil {
		t.Fatal(err)
	}
	_ = f.s.ReportMotion(Closing, Stopped)
	_ = f.s.ReportLift(4000)
	if f.s.OperationalStatus() != op(Closing, Stopped) {
		t.Fatalf("closing: 0x%x", f.s.OperationalStatus())
	}
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(1000)); err != nil {
		t.Fatal(err)
	}
	if !is(f.s.TargetLift(), 1000) || f.s.OperationalStatus() != op(Opening, Stopped) || f.m.lastLift != 1000 || f.m.lift != 2 {
		t.Errorf("reversed: target %v status 0x%x motor %+v", f.s.TargetLift(), f.s.OperationalStatus(), f.m)
	}
	// DownOrClose while opening: closing towards 10000.
	if err := f.invoke(wc.CommandDownOrClose, nil); err != nil || !is(f.s.TargetLift(), Closed) || f.s.OperationalStatus() != op(Closing, Stopped) {
		t.Errorf("down while opening: %v %v 0x%x", err, f.s.TargetLift(), f.s.OperationalStatus())
	}
}

// StopMotion in the middle of a move: Stop reaches the motor, the target becomes the
// current position, nothing moves any more (5.3.7 StopMotion).
func TestStopMidMove(t *testing.T) {
	f := newF(t, lf|paLF|tl|paTL)
	_ = f.s.ReportLift(0)
	_ = f.s.ReportTilt(0)
	if err := f.invoke(wc.CommandDownOrClose, nil); err != nil {
		t.Fatal(err)
	}
	_ = f.s.ReportLift(3300)
	_ = f.s.ReportTilt(10000)
	if f.s.OperationalStatus() != op(Closing, Stopped) {
		t.Fatalf("tilt arrived, lift moving: 0x%x", f.s.OperationalStatus())
	}
	f.rec.Clear()
	if err := f.invoke(wc.CommandStopMotion, nil); err != nil {
		t.Fatal(err)
	}
	if f.m.stops != 1 || !is(f.s.TargetLift(), 3300) || !is(f.s.TargetTilt(), Closed) || f.s.OperationalStatus() != 0 {
		t.Errorf("stop: %+v target %v %v status 0x%x", f.m, f.s.TargetLift(), f.s.TargetTilt(), f.s.OperationalStatus())
	}
	if !f.rec.Dirty(wc.ID, uint32(wc.AttributeOperationalStatus)) || !f.rec.Dirty(wc.ID, uint32(wc.AttributeTargetPositionLiftPercent100ths)) {
		t.Error("stop not reported")
	}
	// A second stop changes nothing and still reaches the motor.
	f.rec.Clear()
	if err := f.invoke(wc.CommandStopMotion, nil); err != nil || f.m.stops != 2 || len(f.rec.Changes) != 0 {
		t.Errorf("second stop: %v %d %+v", err, f.m.stops, f.rec.Changes)
	}
}

// A target equal to the current position: SUCCESS, nothing starts moving, no
// OperationalStatus change is reported; the motor is still told (it may be off by a bit).
func TestTargetEqualsCurrent(t *testing.T) {
	f := newF(t, lf|paLF)
	_ = f.s.ReportLift(4200)
	f.rec.Clear()
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(4200)); err != nil {
		t.Fatal(err)
	}
	if f.s.OperationalStatus() != 0 || !is(f.s.TargetLift(), 4200) || f.m.lift != 1 || len(f.rec.Changes) != 0 {
		t.Errorf("status 0x%x target %v motor %+v changes %+v", f.s.OperationalStatus(), f.s.TargetLift(), f.m, f.rec.Changes)
	}
	// Open when open.
	_ = f.s.ReportLift(Open)
	if err := f.invoke(wc.CommandUpOrOpen, nil); err != nil || f.s.OperationalStatus() != 0 {
		t.Errorf("open when open: %v 0x%x", err, f.s.OperationalStatus())
	}
}

// Tilt without lift (5.3.4: TL without LF): no lift attributes or command, Up and Down move the
// slats only, lift reports are ignored. Lift alone rejects GoToTiltPercentage.
func TestSingleAxisConfigs(t *testing.T) {
	f := newF(t, tl|paTL)
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(5000)); !errors.Is(err, im.UnsupportedCommand) {
		t.Errorf("GoToLift on tilt only: %v", err)
	}
	if _, _, err := et.ReadUint(f.s, uint32(wc.AttributeCurrentPositionLiftPercent100ths)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("lift position on tilt only: %v", err)
	}
	_ = f.s.ReportTilt(5000)
	_ = f.s.ReportLift(1234)
	_ = f.s.ReportMotion(Closing, Stopped)
	if f.s.OperationalStatus() != 0 || !f.s.CurrentLift().IsNull() {
		t.Errorf("lift report on tilt only: 0x%x %v", f.s.OperationalStatus(), f.s.CurrentLift())
	}
	if err := f.invoke(wc.CommandDownOrClose, nil); err != nil || f.m.tilt != 1 || f.m.lift != 0 || f.s.OperationalStatus() != op(Stopped, Closing) {
		t.Errorf("down on tilt only: %v %+v 0x%x", err, f.m, f.s.OperationalStatus())
	}
	if f.s.OperationalStatus()&wc.OperationalStatusGlobal != wc.OperationalStatusBitmap(Closing) {
		t.Error("global does not follow the tilt")
	}

	g := newF(t, lf|paLF)
	if err := g.invoke(wc.CommandGoToTiltPercentage, tilt(5000)); !errors.Is(err, im.UnsupportedCommand) || g.m.tilt != 0 {
		t.Errorf("GoToTilt on lift only: %v", err)
	}
	if err := g.invoke(wc.CommandUpOrOpen, nil); err != nil || g.m.tilt != 0 || g.m.lift != 1 {
		t.Errorf("up on lift only: %v %+v", err, g.m)
	}
}

// Without PositionAware: no target, GoTo 0 opens and anything else closes the whole
// covering (5.3.7 GoToLiftPercentage, CHIP); StopMotion clears the motion the application reported.
func TestWithoutPositionAware(t *testing.T) {
	f := newF(t, lf)
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(1)); err != nil || f.m.lastLift != Closed {
		t.Errorf("GoTo 1: %v sent %d", err, f.m.lastLift)
	}
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(0)); err != nil || f.m.lastLift != Open {
		t.Errorf("GoTo 0: %v sent %d", err, f.m.lastLift)
	}
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(0xFFFF)); err != nil || f.m.lastLift != Closed {
		t.Errorf("GoTo 0xFFFF without PA (CHIP: a direction, no range check): %v", err)
	}
	_ = f.s.ReportMotion(Opening, Stopped)
	if f.s.OperationalStatus() != op(Opening, Stopped) || !f.s.TargetLift().IsNull() {
		t.Fatalf("reported motion: 0x%x %v", f.s.OperationalStatus(), f.s.TargetLift())
	}
	if err := f.invoke(wc.CommandStopMotion, nil); err != nil || f.s.OperationalStatus() != 0 {
		t.Errorf("stop: %v 0x%x", err, f.s.OperationalStatus())
	}
}

// Mode and ConfigStatus (5.3.6): reversal shows as LiftMovementReversed,
// Maintenance and Calibration together keep Maintenance (CHIP SetMode), LedFeedback alone
// keeps the covering operational; the motion lock applies to StopMotion and GoTo too.
func TestModeAndConfigStatus(t *testing.T) {
	f := newF(t, lf|paLF)
	f.s.SetMode(wc.ModeMotorDirectionReversed | wc.ModeLedFeedback)
	if c := f.s.ConfigStatus(); c&wc.ConfigStatusLiftMovementReversed == 0 || c&wc.ConfigStatusOperational == 0 {
		t.Errorf("reversed: 0x%x", c)
	}
	f.s.SetMode(wc.ModeMaintenanceMode | wc.ModeCalibrationMode)
	if f.s.Mode() != wc.ModeMaintenanceMode || f.s.ConfigStatus()&wc.ConfigStatusOperational != 0 {
		t.Errorf("maintenance and calibration: mode 0x%x status 0x%x", f.s.Mode(), f.s.ConfigStatus())
	}
	for _, c := range []struct {
		cmd wc.CommandID
		req im.Encoder
	}{{wc.CommandStopMotion, nil}, {wc.CommandGoToLiftPercentage, lift(10)}, {wc.CommandDownOrClose, nil}} {
		if err := f.invoke(c.cmd, c.req); !errors.Is(err, im.Busy) {
			t.Errorf("command %d in maintenance: %v", c.cmd, err)
		}
	}
	if f.m.lift+f.m.stops != 0 {
		t.Errorf("motor driven while locked: %+v", f.m)
	}
	// A lock decides before the range check (CHIP's order).
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(20000)); !errors.Is(err, im.Busy) {
		t.Errorf("bad value while locked: %v", err)
	}
	// Mode is written through the IM with Manage privilege (5.3.6 Mode; XML writePrivilege=manage).
	for _, a := range f.s.Info().Attributes {
		if a.ID == uint32(wc.AttributeMode) && a.Write != access.Manage {
			t.Errorf("Mode write privilege %v", a.Write)
		}
	}
}

// Ranges and units (5.3.6 positions, 7.19.2 percent100ths): percent100ths 0..10000, the Percentage
// attributes are the 100ths divided by 100 rounded down, null while unknown.
func TestRangesAndPercentage(t *testing.T) {
	f := build(t, Config{Features: lf | paLF | tl | paTL, Percentage: true}, nil, nil)
	if _, set := f.read(wc.AttributeCurrentPositionTiltPercentage); set {
		t.Error("percentage of an unknown position not null")
	}
	for _, c := range []struct{ p, pct uint16 }{{0, 0}, {99, 0}, {100, 1}, {9999, 99}, {10000, 100}} {
		_ = f.s.ReportLift(c.p)
		if v, _ := f.read(wc.AttributeCurrentPositionLiftPercentage); v != uint64(c.pct) {
			t.Errorf("%d: %d%%", c.p, v)
		}
	}
	if err := f.s.ReportTilt(10001); err == nil {
		t.Error("tilt 10001 accepted")
	}
	if err := f.invoke(wc.CommandGoToTiltPercentage, tilt(10000)); err != nil {
		t.Errorf("tilt 10000: %v", err)
	}
	if err := f.invoke(wc.CommandGoToTiltPercentage, tilt(10001)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("tilt 10001: %v", err)
	}
}

// Reporting (5.3.6; 1.4.2 marks the positions and OperationalStatus reportable, no Quieter
// Reporting): every change of a position, target or status is reportable, an unchanged
// value is not, and nothing is quiet.
func TestReporting(t *testing.T) {
	f := build(t, Config{Features: lf | paLF, Percentage: true}, nil, nil)
	_ = f.s.ReportLift(1000)
	f.rec.Clear()
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(5000)); err != nil {
		t.Fatal(err)
	}
	for _, a := range []wc.AttributeID{wc.AttributeTargetPositionLiftPercent100ths, wc.AttributeOperationalStatus} {
		if !f.rec.Dirty(wc.ID, uint32(a)) {
			t.Errorf("0x%x not reported", a)
		}
	}
	for step := uint16(1100); step <= 5000; step += 100 {
		f.rec.Clear()
		_ = f.s.ReportLift(step)
		if !f.rec.Dirty(wc.ID, uint32(wc.AttributeCurrentPositionLiftPercent100ths)) ||
			!f.rec.Dirty(wc.ID, uint32(wc.AttributeCurrentPositionLiftPercentage)) {
			t.Fatalf("step %d not reported", step)
		}
		for _, c := range f.rec.Changes {
			if c.Quiet {
				t.Fatalf("quiet change %+v", c)
			}
		}
	}
	if f.s.OperationalStatus() != 0 {
		t.Errorf("arrived: 0x%x", f.s.OperationalStatus())
	}
	f.rec.Clear()
	_ = f.s.ReportLift(5000)
	_ = f.s.ReportMotion(Stopped, Stopped)
	if len(f.rec.Changes) != 0 {
		t.Errorf("unchanged values reported: %+v", f.rec.Changes)
	}
}

// A Report while a command waits for its callback does not lose the command's target; the
// callback's failure afterwards shows the lift as the application last reported it: at
// 3000 (the target), closing (review of PR #5: a revert must not invent a movement).
func TestReportDuringPendingCommand(t *testing.T) {
	env, _, _ := et.Env(nil)
	var pending []func()
	env.Go = func(f func()) { pending = append(pending, f) }
	fail := error(nil)
	s, _ := New(env, Config{GoToLift: func(uint16) error { return fail }})
	_ = s.ReportLift(2000)
	for len(pending) > 0 { // the Report is handed over through Go too
		f := pending[0]
		pending = pending[1:]
		f()
	}
	if _, err := et.Invoke(s, uint32(wc.CommandGoToLiftPercentage), lift(7000)); err != nil {
		t.Fatal(err)
	}
	_ = s.ReportMotion(Closing, Stopped)
	_ = s.ReportLift(3000)
	fail = errors.New("CLU timeout")
	if len(pending) != 2 {
		t.Fatalf("%d hand-offs", len(pending))
	}
	pending[1]() // the reports arrive first
	if !is(s.TargetLift(), 7000) || s.OperationalStatus() != op(Closing, Stopped) {
		t.Errorf("report replaced the command: %v 0x%x", s.TargetLift(), s.OperationalStatus())
	}
	pending[0]() // then the callback fails
	pending = nil
	if !is(s.TargetLift(), 3000) || s.OperationalStatus() != op(Closing, Stopped) {
		t.Errorf("after failure: %v 0x%x", s.TargetLift(), s.OperationalStatus())
	}
}

// matter.js WindowCoveringServerTest "WindowCoveringServer type": a Shutter lifts or tilts,
// not both (5.3.6 Type, CHIP's constructor check).
func TestShutterType(t *testing.T) {
	env, _, _ := et.Env(nil)
	for _, c := range []struct {
		f  wc.Feature
		ok bool
	}{{lf, true}, {tl, true}, {lf | tl, false}} {
		_, err := New(env, Config{Features: c.f, Type: dm.Some(wc.TypeShutter)})
		if (err == nil) != c.ok {
			t.Errorf("Shutter with features 0x%x: %v", c.f, err)
		}
	}
}

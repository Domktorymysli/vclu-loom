package windowcovering

// Ports of connectedhomeip src/app/clusters/window-covering-server/tests/TestWindowCoveringCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests). Each test
// names the CHIP test and line. CHIP's MockWindowCoveringDelegate is the Config callbacks;
// its TestServerClusterContext shared across boots is one storage.Memory.

import (
	"errors"
	"testing"

	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

const (
	lf   = wc.FeatureLift
	tl   = wc.FeatureTilt
	paLF = wc.FeaturePositionAwareLift
	paTL = wc.FeaturePositionAwareTilt
)

// mock is CHIP's MockWindowCoveringDelegate.
type mock struct {
	lift, tilt, stops, modes int
	lastLift, lastTilt       uint16
	lastMode                 wc.ModeBitmap
	moveErr, stopErr         error
}

func (m *mock) reset() { m.lift, m.tilt, m.stops, m.modes = 0, 0, 0, 0 }

type fixture struct {
	t   *testing.T
	s   *Server
	m   *mock
	rec *et.Recorder
}

func build(t *testing.T, cfg Config, store storage.Store, m *mock) *fixture {
	t.Helper()
	env, _, rec := et.Env(store)
	if m == nil {
		m = &mock{}
	}
	cfg.GoToLift = func(p uint16) error { m.lift++; m.lastLift = p; return m.moveErr }
	cfg.GoToTilt = func(p uint16) error { m.tilt++; m.lastTilt = p; return m.moveErr }
	cfg.Stop = func() error { m.stops++; return m.stopErr }
	cfg.Mode = func(v wc.ModeBitmap) error { m.modes++; m.lastMode = v; return nil }
	s, err := New(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, s: s, m: m, rec: rec}
}

func newF(t *testing.T, f wc.Feature) *fixture { return build(t, Config{Features: f}, nil, nil) }

func (f *fixture) invoke(cmd wc.CommandID, req im.Encoder) error {
	f.t.Helper()
	_, err := et.Invoke(f.s, uint32(cmd), req)
	return err
}

func (f *fixture) read(a wc.AttributeID) (uint64, bool) {
	f.t.Helper()
	v, set, err := et.ReadUint(f.s, uint32(a))
	if err != nil {
		f.t.Fatalf("read 0x%x: %v", a, err)
	}
	return v, set
}

func ids[T ~uint32](v ...T) []uint32 {
	out := make([]uint32, len(v))
	for i, x := range v {
		out[i] = uint32(x)
	}
	return out
}

var mandatory = ids(wc.AttributeType, wc.AttributeConfigStatus, wc.AttributeOperationalStatus, wc.AttributeEndProductType, wc.AttributeMode)

func lift(p uint16) *wc.GoToLiftPercentageRequest {
	return &wc.GoToLiftPercentageRequest{LiftPercent100thsValue: dm.Percent100ths(p)}
}

func tilt(p uint16) *wc.GoToTiltPercentageRequest {
	return &wc.GoToTiltPercentageRequest{TiltPercent100thsValue: dm.Percent100ths(p)}
}

func is(v dm.Nullable[uint16], want uint16) bool { x, ok := v.Get(); return ok && x == want }

// TestWindowCoveringCluster.cpp:102 StartupShutdown; the constructor checks (CHIP dies) are errors here.
func TestCHIPStartupAndConfigChecks(t *testing.T) {
	f := newF(t, lf|paLF)
	f.s.Stop()
	env, _, _ := et.Env(nil)
	for _, c := range []Config{
		{Features: paLF}, {Features: tl | paLF}, {Features: lf | paTL}, {Features: wc.FeatureAbsolutePosition | lf},
		{Features: lf | tl, Type: dm.Some(wc.TypeRollerShade)},
		{Features: lf, Type: dm.Some(wc.TypeTiltBlindTiltOnly)},
		{Features: tl, Type: dm.Some(wc.TypeDrapery)},
	} {
		if _, err := New(env, c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	for _, c := range []Config{
		{Features: lf | tl, Type: dm.Some(wc.TypeTiltBlindLiftAndTilt)},
		{Features: lf, Type: dm.Some(wc.TypeProjectorScreen)},
		{Features: tl, Type: dm.Some(wc.TypeShutter)},
	} {
		if _, err := New(env, c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// TestWindowCoveringCluster.cpp:113, :133, :156 and :180 AttributesList_*.
func TestCHIPAttributesList(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		want []uint32
	}{
		{"LiftOnly", Config{Features: lf}, mandatory},
		{"PositionAwareLift", Config{Features: lf | paLF},
			append(ids(wc.AttributeTargetPositionLiftPercent100ths, wc.AttributeCurrentPositionLiftPercent100ths), mandatory...)},
		{"PositionAwareTilt", Config{Features: tl | paTL},
			append(ids(wc.AttributeTargetPositionTiltPercent100ths, wc.AttributeCurrentPositionTiltPercent100ths), mandatory...)},
		{"AllFeaturesAndOptionals", Config{Features: lf | tl | paLF | paTL, Percentage: true, Actuations: true, SafetyStatus: true},
			append(ids(wc.AttributeNumberOfActuationsLift, wc.AttributeNumberOfActuationsTilt, wc.AttributeCurrentPositionLiftPercentage,
				wc.AttributeCurrentPositionTiltPercentage, wc.AttributeSafetyStatus,
				wc.AttributeTargetPositionLiftPercent100ths, wc.AttributeCurrentPositionLiftPercent100ths,
				wc.AttributeTargetPositionTiltPercent100ths, wc.AttributeCurrentPositionTiltPercent100ths), mandatory...)},
	} {
		f := build(t, c.cfg, nil, nil)
		if got := et.AttributeIDs(f.s); !et.SameSet(got, c.want) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// TestWindowCoveringCluster.cpp:219, :237 and :255 AcceptedCommands_*.
func TestCHIPAcceptedCommands(t *testing.T) {
	base := ids(wc.CommandUpOrOpen, wc.CommandDownOrClose, wc.CommandStopMotion)
	for _, c := range []struct {
		f    wc.Feature
		want []uint32
	}{
		{lf, append(ids(wc.CommandGoToLiftPercentage), base...)},
		{tl, append(ids(wc.CommandGoToTiltPercentage), base...)},
		{lf | tl, append(ids(wc.CommandGoToLiftPercentage, wc.CommandGoToTiltPercentage), base...)},
	} {
		if got := et.CommandIDs(newF(t, c.f).s); !et.SameSet(got, c.want) {
			t.Errorf("features 0x%x: %v", c.f, got)
		}
	}
}

// TestWindowCoveringCluster.cpp:274 ReadMandatoryDefaults.
func TestCHIPReadMandatoryDefaults(t *testing.T) {
	f := newF(t, lf|tl)
	for _, c := range []struct {
		a    wc.AttributeID
		want uint64
	}{
		{wc.AttributeType, uint64(wc.TypeUnknown)}, {wc.AttributeEndProductType, uint64(wc.EndProductTypeUnknown)},
		{wc.AttributeConfigStatus, uint64(wc.ConfigStatusOperational)}, {wc.AttributeOperationalStatus, 0}, {wc.AttributeMode, 0},
	} {
		if v, _ := f.read(c.a); v != c.want {
			t.Errorf("attribute 0x%x = %d, want %d", c.a, v, c.want)
		}
	}
	if fm := f.s.Info().FeatureMap; fm&uint32(lf|tl) != uint32(lf|tl) {
		t.Errorf("feature map 0x%x", fm)
	}
}

// TestWindowCoveringCluster.cpp:314 StartupDerivesConfigStatus.
func TestCHIPStartupDerivesConfigStatus(t *testing.T) {
	f := newF(t, lf|paLF|tl|paTL)
	want := uint64(wc.ConfigStatusOperational | wc.ConfigStatusLiftPositionAware | wc.ConfigStatusTiltPositionAware)
	if v, _ := f.read(wc.AttributeConfigStatus); v != want {
		t.Errorf("ConfigStatus 0x%x", v)
	}
}

// TestWindowCoveringCluster.cpp:335 StartupDerivationFollowsPersistedMode.
func TestCHIPStartupDerivationFollowsPersistedMode(t *testing.T) {
	store := storage.NewMemory()
	build(t, Config{Features: lf}, store, nil).s.SetMode(wc.ModeMaintenanceMode)
	f := build(t, Config{Features: lf}, store, nil)
	if f.s.Mode() != wc.ModeMaintenanceMode || f.s.ConfigStatus() != 0 {
		t.Errorf("Mode 0x%x ConfigStatus 0x%x", f.s.Mode(), f.s.ConfigStatus())
	}
}

// TestWindowCoveringCluster.cpp:366 ReadEnabledOptionalDefaults, :392 ReadDisabledOptionalIsUnsupported.
func TestCHIPOptionalAttributes(t *testing.T) {
	f := build(t, Config{Features: lf | tl, Actuations: true}, nil, nil)
	for _, a := range []wc.AttributeID{wc.AttributeNumberOfActuationsLift, wc.AttributeNumberOfActuationsTilt} {
		if v, _ := f.read(a); v != 0 {
			t.Errorf("0x%x = %d", a, v)
		}
	}
	f = newF(t, lf)
	if _, _, err := et.ReadUint(f.s, uint32(wc.AttributeNumberOfActuationsLift)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("disabled optional: %v", err)
	}
}

// TestWindowCoveringCluster.cpp:406 ReadNullablePositionRoundTrip.
func TestCHIPReadNullablePositionRoundTrip(t *testing.T) {
	f := newF(t, lf|paLF)
	if _, set := f.read(wc.AttributeCurrentPositionLiftPercent100ths); set {
		t.Error("default not null")
	}
	f.s.SetCurrentLift(dm.NonNull[uint16](4200))
	if v, set := f.read(wc.AttributeCurrentPositionLiftPercent100ths); !set || v != 4200 {
		t.Errorf("%d %v", v, set)
	}
	f.s.SetCurrentLift(dm.Null[uint16]())
	if _, set := f.read(wc.AttributeCurrentPositionLiftPercent100ths); set {
		t.Error("not null again")
	}
}

// TestWindowCoveringCluster.cpp:433 WriteMode_ValidAndConstraint.
func TestCHIPWriteModeConstraint(t *testing.T) {
	f := newF(t, lf)
	for _, v := range []uint64{0, 0x0F} {
		if err := et.WriteUint(f.s, uint32(wc.AttributeMode), v); err != nil {
			t.Errorf("Mode %d: %v", v, err)
		}
	}
	if err := et.WriteUint(f.s, uint32(wc.AttributeMode), 0x10); !errors.Is(err, im.ConstraintError) {
		t.Errorf("Mode 0x10: %v", err)
	}
}

// TestWindowCoveringCluster.cpp:457 WriteMode_DirtyAndNoOp.
func TestCHIPWriteModeDirty(t *testing.T) {
	f := newF(t, lf)
	f.rec.Clear()
	if err := et.WriteUint(f.s, uint32(wc.AttributeMode), uint64(wc.ModeMaintenanceMode)); err != nil {
		t.Fatal(err)
	}
	if !f.rec.Dirty(wc.ID, uint32(wc.AttributeMode)) || !f.rec.Dirty(wc.ID, uint32(wc.AttributeConfigStatus)) || len(f.rec.Changes) != 2 {
		t.Errorf("changes %+v", f.rec.Changes)
	}
	f.rec.Clear()
	if err := et.WriteUint(f.s, uint32(wc.AttributeMode), uint64(wc.ModeMaintenanceMode)); err != nil || len(f.rec.Changes) != 0 {
		t.Errorf("no-op write: %v %+v", err, f.rec.Changes)
	}
}

// TestWindowCoveringCluster.cpp:486 SetterDirtyAndNoOp.
func TestCHIPSetterDirtyAndNoOp(t *testing.T) {
	f := build(t, Config{Features: lf, Actuations: true}, nil, nil)
	f.rec.Clear()
	f.s.SetNumberOfActuationsLift(5)
	if !f.rec.Dirty(wc.ID, uint32(wc.AttributeNumberOfActuationsLift)) || f.s.NumberOfActuationsLift() != 5 {
		t.Error("not dirty")
	}
	f.rec.Clear()
	f.s.SetNumberOfActuationsLift(5)
	if len(f.rec.Changes) != 0 {
		t.Error("no-op marked dirty")
	}
}

// TestWindowCoveringCluster.cpp:513 Command_UpOrOpen_DownOrClose.
func TestCHIPUpOrOpenDownOrClose(t *testing.T) {
	f := newF(t, lf|tl|paLF|paTL)
	if err := f.invoke(wc.CommandUpOrOpen, nil); err != nil {
		t.Fatal(err)
	}
	if f.m.lift+f.m.tilt != 2 || !is(f.s.TargetLift(), Open) || !is(f.s.TargetTilt(), Open) {
		t.Errorf("up: %+v lift %v tilt %v", f.m, f.s.TargetLift(), f.s.TargetTilt())
	}
	f.m.reset()
	if err := f.invoke(wc.CommandDownOrClose, nil); err != nil {
		t.Fatal(err)
	}
	if f.m.lift+f.m.tilt != 2 || f.m.lastLift != Closed || !is(f.s.TargetLift(), Closed) || !is(f.s.TargetTilt(), Closed) {
		t.Errorf("down: %+v", f.m)
	}
}

// TestWindowCoveringCluster.cpp:542 Command_StopMotion.
func TestCHIPStopMotion(t *testing.T) {
	f := newF(t, lf|paLF)
	if err := f.invoke(wc.CommandStopMotion, nil); err != nil || f.m.stops != 1 {
		t.Errorf("%v, %d stops", err, f.m.stops)
	}
}

// TestWindowCoveringCluster.cpp:559 Command_GoToLiftPercentage.
func TestCHIPGoToLiftPercentage(t *testing.T) {
	f := newF(t, lf|paLF)
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(5000)); err != nil || f.m.lift != 1 || f.m.lastLift != 5000 || !is(f.s.TargetLift(), 5000) {
		t.Errorf("5000: %v %+v", err, f.m)
	}
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(Closed)); err != nil || !is(f.s.TargetLift(), Closed) {
		t.Errorf("10000: %v", err)
	}
	f.m.reset()
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(Closed+1)); !errors.Is(err, im.ConstraintError) || f.m.lift != 0 || !is(f.s.TargetLift(), Closed) {
		t.Errorf("10001: %v %+v", err, f.m)
	}
}

// TestWindowCoveringCluster.cpp:605 Command_GoToTiltPercentage.
func TestCHIPGoToTiltPercentage(t *testing.T) {
	f := newF(t, tl|paTL)
	if err := f.invoke(wc.CommandGoToTiltPercentage, tilt(2500)); err != nil || f.m.tilt != 1 || f.m.lift != 0 || !is(f.s.TargetTilt(), 2500) {
		t.Errorf("2500: %v %+v", err, f.m)
	}
	f.m.reset()
	if err := f.invoke(wc.CommandGoToTiltPercentage, tilt(Closed+500)); !errors.Is(err, im.ConstraintError) || f.m.tilt != 0 {
		t.Errorf("10500: %v %+v", err, f.m)
	}
}

// TestWindowCoveringCluster.cpp:640 MotionLock.
func TestCHIPMotionLock(t *testing.T) {
	f := newF(t, lf)
	if err := f.invoke(wc.CommandUpOrOpen, nil); err != nil {
		t.Error(err)
	}
	f.s.SetMode(wc.ModeMaintenanceMode)
	if err := f.invoke(wc.CommandUpOrOpen, nil); !errors.Is(err, im.Busy) {
		t.Errorf("maintenance: %v", err)
	}
	f.s.SetMode(wc.ModeCalibrationMode)
	if err := f.invoke(wc.CommandUpOrOpen, nil); !errors.Is(err, im.Failure) {
		t.Errorf("calibration: %v", err)
	}
}

// TestWindowCoveringCluster.cpp:681 Delegate_StopMotionInProgressKeepsTarget. Not ported as
// such: the Stop callback runs after the loop decided the target (CHIP asks its delegate
// synchronously). StopMotion sets the target to the current position; a covering still
// coasting reports its motion and positions, and the target follows ReportMotion(Stopped).
func TestCHIPStopMotionTargetFollowsReports(t *testing.T) {
	f := newF(t, lf|paLF)
	if err := f.s.ReportLift(1000); err != nil {
		t.Fatal(err)
	}
	if err := f.invoke(wc.CommandGoToLiftPercentage, lift(3000)); err != nil || !is(f.s.TargetLift(), 3000) {
		t.Fatal(err)
	}
	if err := f.invoke(wc.CommandStopMotion, nil); err != nil || !is(f.s.TargetLift(), 1000) || f.s.OperationalStatus() != 0 {
		t.Errorf("stop: %v target %v status 0x%x", err, f.s.TargetLift(), f.s.OperationalStatus())
	}
	_ = f.s.ReportMotion(Closing, Stopped)
	_ = f.s.ReportLift(1200)
	_ = f.s.ReportMotion(Stopped, Stopped)
	if !is(f.s.TargetLift(), 1200) || f.s.OperationalStatus() != 0 {
		t.Errorf("after coasting: target %v status 0x%x", f.s.TargetLift(), f.s.OperationalStatus())
	}
}

// TestWindowCoveringCluster.cpp:707 Delegate_MovementFailureIsNotPropagated. Deliberately
// different (docs/notes/app-api.md, Command results): the command is answered FAILURE and
// the target goes back to the last accepted one.
func TestCHIPMovementFailureReverts(t *testing.T) {
	f := newF(t, lf|paLF)
	_ = f.s.ReportLift(2000)
	f.m.moveErr = errors.New("motor")
	err := f.invoke(wc.CommandGoToLiftPercentage, lift(6000))
	if !errors.Is(err, f.m.moveErr) || f.m.lift != 1 {
		t.Errorf("err %v, %d calls", err, f.m.lift)
	}
	if !is(f.s.TargetLift(), 2000) || f.s.OperationalStatus() != 0 {
		t.Errorf("target %v status 0x%x", f.s.TargetLift(), f.s.OperationalStatus())
	}
}

// TestWindowCoveringCluster.cpp:731 PersistenceRoundTrip.
func TestCHIPPersistenceRoundTrip(t *testing.T) {
	store := storage.NewMemory()
	cfg := Config{Features: lf | tl | paLF, Actuations: true}
	f := build(t, cfg, store, nil)
	f.s.SetNumberOfActuationsLift(7)
	f.s.SetNumberOfActuationsTilt(9)
	f.s.SetCurrentLift(dm.NonNull[uint16](2500))
	f.s.Stop()
	f = build(t, cfg, store, nil)
	if f.s.NumberOfActuationsLift() != 7 || f.s.NumberOfActuationsTilt() != 9 || !is(f.s.CurrentLift(), 2500) || f.s.Type() != wc.TypeUnknown {
		t.Errorf("after restart: %d %d %v %d", f.s.NumberOfActuationsLift(), f.s.NumberOfActuationsTilt(), f.s.CurrentLift(), f.s.Type())
	}
}

// TestWindowCoveringCluster.cpp:773 StartupNotifiesDelegateWhenRestoredModeIsCalibrating.
func TestCHIPStartupNotifiesCalibration(t *testing.T) {
	store := storage.NewMemory()
	cfg := Config{Features: lf | paLF}
	build(t, cfg, store, nil).s.SetMode(wc.ModeCalibrationMode)
	m := &mock{}
	f := build(t, cfg, store, m)
	if f.s.Mode()&wc.ModeCalibrationMode == 0 || m.modes != 1 || m.lastMode&wc.ModeCalibrationMode == 0 {
		t.Errorf("mode 0x%x, %d calls", f.s.Mode(), m.modes)
	}
	// A bridged device drives nothing at creation.
	env, _, _ := et.Env(store)
	env.Bridged = true
	calls := 0
	if _, err := New(env, Config{Features: lf | paLF, Mode: func(wc.ModeBitmap) error { calls++; return nil }}); err != nil || calls != 0 {
		t.Errorf("bridged: %v, %d calls", err, calls)
	}
}

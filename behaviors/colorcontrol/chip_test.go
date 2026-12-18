package colorcontrol

// Ports of connectedhomeip src/app/clusters/color-control-server/tests/TestColorControl{Cluster,
// Attributes,Commands,Coupling,Persistence,Scenes}.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests). Each test names the CHIP test and line.
// CHIP's TimerDelegateMock is the fake clock; its hue is 16 bits wide, CurrentHue its high
// byte, so CHIP's EnhancedHue() is our Hue<<8 here. The EnhancedHue and ColorLoop cases
// are not ported (features not implemented; CONFORMANCE.md lists them).

import (
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

const (
	hsMode = cc.ColorModeCurrentHueAndCurrentSaturation
	xyMode = cc.ColorModeCurrentXAndCurrentY
	ctMode = cc.ColorModeColorTemperatureMireds
)

type fixture struct {
	t     *testing.T
	s     *Server
	env   *endpoint.Env
	clk   *clock.Fake
	rec   *et.Recorder
	store *storage.Memory
	out   []Color
}

func newFixture(t *testing.T, cfg Config, store *storage.Memory) *fixture {
	t.Helper()
	if store == nil {
		store = storage.NewMemory()
	}
	f := &fixture{t: t, store: store}
	f.env, f.clk, f.rec = et.Env(store)
	if cfg.Output == nil {
		cfg.Output = func(c Color) error { f.out = append(f.out, c); return nil }
	}
	f.s = New(f.env, cfg)
	return f
}

func (f *fixture) advance(ms int) { f.clk.Advance(time.Duration(ms) * time.Millisecond) }

// complete runs any finite transition to its end (CHIP Complete: 120 s).
func (f *fixture) complete() { f.advance(120000) }

func (f *fixture) eh() uint16 { return uint16(f.s.Color().Hue) << 8 }

func (f *fixture) remaining() uint64 {
	f.t.Helper()
	v, _, err := et.ReadUint(f.s, uint32(cc.AttributeRemainingTime))
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func st(err error) im.Status {
	if err == nil {
		return im.Success
	}
	return im.StatusOf(err).Status
}

func hsCfg() Config {
	return Config{Features: cc.FeatureHueSaturation, Initial: dm.Some(Color{Mode: hsMode, Hue: 10, Saturation: 20})}
}

func xyCfg() Config {
	return Config{Features: cc.FeatureXY, Initial: dm.Some(Color{Mode: xyMode, X: 1000, Y: 2000})}
}

func ctCfg() Config {
	return Config{Features: cc.FeatureColorTemperature, Initial: dm.Some(Color{Mode: ctMode, Mireds: 250}),
		PhysicalMinMireds: 100, PhysicalMaxMireds: 400}
}

const none = cc.OptionsBitmap(0)

// --- TestColorControlCluster.cpp

// MakeConfig, TestColorControlCluster.cpp:40: CT + XY, color temperature 250, physical 100..400.
func clusterCfg() Config {
	c := ctCfg()
	c.Features |= cc.FeatureXY
	c.CoupleMinMireds = 150
	return c
}

// AccessorsReflectConfiguredMode, TestColorControlCluster.cpp:59.
func TestAccessorsReflectConfiguredMode(t *testing.T) {
	f := newFixture(t, clusterCfg(), nil)
	if f.s.Mode() != ctMode || f.s.Color().Mireds != 250 || f.s.Color().X != 0 || f.s.Color().Y != 0 {
		t.Fatalf("%+v", f.s.Color())
	}
}

// SupportsModeReflectsFeatures, TestColorControlCluster.cpp:72.
func TestSupportsModeReflectsFeatures(t *testing.T) {
	f := newFixture(t, clusterCfg(), nil)
	if !f.s.supports(ctMode) || !f.s.supports(xyMode) || f.s.supports(hsMode) {
		t.Fatal("supported modes")
	}
}

// ColorTemperatureCommandBoundaries, TestColorControlCluster.cpp:81.
func TestColorTemperatureCommandBoundaries(t *testing.T) {
	f := newFixture(t, clusterCfg(), nil)
	s := f.s
	for _, c := range []struct {
		err  error
		want im.Status
	}{
		{s.MoveToColorTemperature(MaxMireds+1, 0, none, none), im.ConstraintError},
		{s.MoveToColorTemperature(200, maxTransition+1, none, none), im.ConstraintError},
		{s.MoveColorTemperature(cc.MoveModeUp, 10, MaxMireds+1, 0, none, none), im.ConstraintError},
		{s.MoveColorTemperature(cc.MoveModeUp, 10, 0, MaxMireds+1, none, none), im.ConstraintError},
		{s.MoveColorTemperature(cc.MoveModeUp, 0, 0, 0, none, none), im.InvalidCommand},
		{s.MoveColorTemperature(cc.MoveModeStop, 0, 0, 0, none, none), im.Success},
		{s.StepColorTemperature(cc.StepModeUp, 10, maxTransition+1, 0, 0, none, none), im.ConstraintError},
		{s.StepColorTemperature(cc.StepModeUp, 10, 0, MaxMireds+1, 0, none, none), im.ConstraintError},
	} {
		if st(c.err) != c.want {
			t.Errorf("got %v, want %v", st(c.err), c.want)
		}
	}
}

// MoveToColorBoundaries, TestColorControlCluster.cpp:101.
func TestMoveToColorBoundaries(t *testing.T) {
	s := newFixture(t, clusterCfg(), nil).s
	if st(s.MoveToColor(MaxXY+1, 100, 0, none, none)) != im.ConstraintError ||
		st(s.MoveToColor(100, MaxXY+1, 0, none, none)) != im.ConstraintError ||
		st(s.MoveToColor(100, 100, maxTransition+1, none, none)) != im.ConstraintError {
		t.Fatal("out of range accepted")
	}
}

// TestInterpolate, TestColorControlCluster.cpp:116-156: the position math of an axis.
func TestInterpolate(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(a axis, ms int) (int32, bool) {
		a.t0 = t0
		return a.at(t0.Add(time.Duration(ms) * time.Millisecond))
	}
	ramp := axis{start: 20, delta: 100, dur: time.Second}
	if v, done := at(ramp, 500); v != 70 || done { // RampReachesExactEndpoint, :116
		t.Fatal(v, done)
	}
	if v, done := at(ramp, 1000); v != 120 || !done {
		t.Fatal(v, done)
	}
	if v, _ := at(ramp, 5000); v != 120 {
		t.Fatal(v)
	}
	down := axis{start: 200, delta: -100, dur: time.Second} // NegativeDeltaRampsDown, :128
	if v, _ := at(down, 250); v != 175 {
		t.Fatal(v)
	}
	if v, _ := at(down, 1000); v != 100 {
		t.Fatal(v)
	}
	if v, done := at(axis{start: 20, delta: 100}, 0); v != 120 || !done { // ZeroDurationArrivesImmediately, :134
		t.Fatal(v, done)
	}
	rate := axis{start: 0x100, delta: 100, rate: true} // RateMoveWrapsAndNeverArrives, :143
	if v, done := at(rate, 2000); v != 0x100+200 || done {
		t.Fatal(v, done)
	}
	if v, _ := at(axis{start: 0x100, delta: 0x1000, rate: true}, 16000); v != 0x100 {
		t.Fatal(v)
	}
	if v, _ := at(axis{start: 0x100, delta: -0x200, rate: true}, 1000); v != 0xFF00 {
		t.Fatal(v)
	}
}

// --- TestColorControlAttributes.cpp

// FeatureMapAndColorCapabilities, TestColorControlAttributes.cpp:72.
func TestFeatureMapAndColorCapabilities(t *testing.T) {
	cfg := ctCfg()
	cfg.Features |= cc.FeatureXY
	s := newFixture(t, cfg, nil).s
	caps, _, err := et.ReadUint(s, uint32(cc.AttributeColorCapabilities))
	if err != nil || s.Info().FeatureMap != uint32(cfg.Features) || caps != uint64(cfg.Features) || s.Info().Revision == 0 {
		t.Fatal(s.Info().FeatureMap, caps, err)
	}
}

// OptionsWriteRoundTrip, TestColorControlAttributes.cpp:96: reserved bits are kept.
func TestOptionsWriteRoundTrip(t *testing.T) {
	s := newFixture(t, ctCfg(), nil).s
	for _, v := range []uint64{1, 0, 2} {
		if err := et.WriteUint(s, uint32(cc.AttributeOptions), v); err != nil {
			t.Fatal(err)
		}
		if got, _, _ := et.ReadUint(s, uint32(cc.AttributeOptions)); got != v {
			t.Fatal(got, v)
		}
	}
}

// StartUpColorTemperatureWriteRoundTripAndConstraint, TestColorControlAttributes.cpp:122.
func TestStartUpColorTemperatureWriteRoundTripAndConstraint(t *testing.T) {
	s := newFixture(t, ctCfg(), nil).s
	a := uint32(cc.AttributeStartUpColorTemperatureMireds)
	if err := et.WriteUint(s, a, 300); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := et.ReadUint(s, a); !ok || v != 300 {
		t.Fatal(v, ok)
	}
	if st(et.WriteUint(s, a, 0xFF00)) != im.ConstraintError {
		t.Fatal("0xFF00 accepted")
	}
}

// AttributesListIsFeatureGated, TestColorControlAttributes.cpp:143.
func TestAttributesListIsFeatureGated(t *testing.T) {
	has := func(s *Server, a cc.AttributeID) bool {
		return strings.Contains(" "+join(et.AttributeIDs(s))+" ", " "+itoa(uint32(a))+" ")
	}
	ct := newFixture(t, ctCfg(), nil).s
	if !has(ct, cc.AttributeColorTemperatureMireds) || has(ct, cc.AttributeCurrentX) {
		t.Fatal("CT list")
	}
	xy := newFixture(t, Config{Features: cc.FeatureXY, Initial: dm.Some(Color{Mode: xyMode, X: 1, Y: 2})}, nil).s
	if !has(xy, cc.AttributeCurrentX) || !has(xy, cc.AttributeCurrentY) || has(xy, cc.AttributeColorTemperatureMireds) {
		t.Fatal("XY list")
	}
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v /= 10 {
		b = append([]byte{byte('0' + v%10)}, b...)
	}
	return string(b)
}

func join(ids []uint32) string {
	var s []string
	for _, id := range ids {
		s = append(s, itoa(id))
	}
	return strings.Join(s, " ")
}

// StartupAppliesStartUpColorTemperature, TestColorControlAttributes.cpp:163.
func TestStartupAppliesStartUpColorTemperature(t *testing.T) {
	cfg := ctCfg()
	cfg.StartUpMireds = dm.NonNull[uint16](300)
	s := newFixture(t, cfg, nil).s
	if s.Mode() != ctMode || s.Color().Mireds != 300 {
		t.Fatalf("%+v", s.Color())
	}
}

// --- TestColorControlCommands.cpp

// MoveToSaturation, TestColorControlCommands.cpp:107.
func TestMoveToSaturation(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	if st(f.s.MoveToSaturation(200, 10, none, none)) != im.Success {
		t.Fatal()
	}
	f.complete()
	if f.s.Color().Saturation != 200 || st(f.s.MoveToSaturation(255, 10, none, none)) != im.ConstraintError {
		t.Fatal(f.s.Color())
	}
}

// MoveSaturation, TestColorControlCommands.cpp:118.
func TestMoveSaturation(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveSaturation(cc.MoveModeUp, 50, none, none)
	f.complete()
	if f.s.Color().Saturation != MaxSaturation {
		t.Fatal(f.s.Color())
	}
	_ = f.s.MoveSaturation(cc.MoveModeDown, 50, none, none)
	f.complete()
	if f.s.Color().Saturation != 0 {
		t.Fatal(f.s.Color())
	}
	if st(f.s.MoveSaturation(cc.MoveModeUp, 0, none, none)) != im.InvalidCommand ||
		st(f.s.MoveSaturation(cc.MoveModeStop, 0, none, none)) != im.Success {
		t.Fatal("rate 0")
	}
}

// StepSaturation, TestColorControlCommands.cpp:134.
func TestStepSaturation(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.StepSaturation(cc.StepModeUp, 100, 10, none, none)
	f.complete()
	if f.s.Color().Saturation != 120 {
		t.Fatal(f.s.Color())
	}
	_ = f.s.StepSaturation(cc.StepModeUp, 250, 10, none, none)
	f.complete()
	if f.s.Color().Saturation != MaxSaturation || st(f.s.StepSaturation(cc.StepModeUp, 0, 10, none, none)) != im.InvalidCommand {
		t.Fatal(f.s.Color())
	}
}

// MoveToHue, TestColorControlCommands.cpp:183.
func TestMoveToHue(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveToHue(100, cc.DirectionShortest, 10, none, none)
	f.complete()
	if f.eh() != 100<<8 || st(f.s.MoveToHue(100, cc.DirectionDown+1, 10, none, none)) != im.InvalidCommand {
		t.Fatal(f.s.Color())
	}
}

// MoveToHueHalfCircleTieGoesUp, TestColorControlCommands.cpp:205, with legacy hues: from 0x1000
// to 0x9000 (half a circle), Shortest and Longest both go up.
func TestMoveToHueHalfCircleTieGoesUp(t *testing.T) {
	for _, dir := range []cc.DirectionEnum{cc.DirectionShortest, cc.DirectionLongest} {
		cfg := hsCfg()
		cfg.Initial = dm.Some(Color{Mode: hsMode, Hue: 0x10, Saturation: 20})
		f := newFixture(t, cfg, nil)
		_ = f.s.MoveToHue(0x90, dir, 200, none, none)
		f.advance(10000)
		if f.eh() != 0x5000 {
			t.Fatalf("%v: %#x", dir, f.eh())
		}
		f.complete()
		if f.eh() != 0x9000 {
			t.Fatalf("%v: %#x", dir, f.eh())
		}
	}
}

// StepHue, TestColorControlCommands.cpp:222.
func TestStepHue(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.StepHue(cc.StepModeUp, 20, 10, none, none)
	f.complete()
	if f.eh() != 0x0A00+20<<8 || st(f.s.StepHue(cc.StepModeUp+1, 20, 10, none, none)) != im.InvalidCommand ||
		st(f.s.StepHue(cc.StepModeUp, 0, 10, none, none)) != im.InvalidCommand {
		t.Fatal(f.s.Color())
	}
}

// MoveHueRateThenStop, TestColorControlCommands.cpp:234.
func TestMoveHueRateThenStop(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveHue(cc.MoveModeUp, 10, none, none)
	f.advance(1000)
	if f.eh() != 0x0A00+2560 {
		t.Fatalf("%#x", f.eh())
	}
	frozen := f.eh()
	_ = f.s.MoveHue(cc.MoveModeStop, 0, none, none)
	f.advance(1000)
	if f.eh() != frozen || st(f.s.MoveHue(2, 10, none, none)) != im.InvalidCommand {
		t.Fatal(f.s.Color())
	}
	f.advance(1000)
	if f.eh() != frozen {
		t.Fatal(f.s.Color())
	}
}

// MoveStopHaltsBothAxes, TestColorControlCommands.cpp:259: either Stop halts hue and saturation.
func TestMoveStopHaltsBothAxes(t *testing.T) {
	for _, stopHue := range []bool{true, false} {
		f := newFixture(t, hsCfg(), nil)
		_ = f.s.MoveHue(cc.MoveModeUp, 10, none, none)
		_ = f.s.MoveSaturation(cc.MoveModeUp, 50, none, none)
		f.advance(1000)
		h, s := f.eh(), f.s.Color().Saturation
		if s >= MaxSaturation {
			t.Fatal(s)
		}
		if stopHue {
			_ = f.s.MoveHue(cc.MoveModeStop, 0, none, none)
		} else {
			_ = f.s.MoveSaturation(cc.MoveModeStop, 0, none, none)
		}
		f.complete()
		if f.eh() != h || f.s.Color().Saturation != s {
			t.Fatal(stopHue, f.s.Color())
		}
	}
}

// MoveHueRateDownWrapsBelowZero, TestColorControlCommands.cpp:295.
func TestMoveHueRateDownWrapsBelowZero(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveHue(cc.MoveModeDown, 10, none, none)
	f.advance(1500)
	if f.eh() != 64256 {
		t.Fatal(f.eh())
	}
}

// MoveToHueDownwardArc, TestColorControlCommands.cpp:308.
func TestMoveToHueDownwardArc(t *testing.T) {
	for _, dir := range []cc.DirectionEnum{cc.DirectionDown, cc.DirectionLongest} {
		f := newFixture(t, hsCfg(), nil)
		_ = f.s.MoveToHue(100, dir, 200, none, none)
		f.advance(10000)
		if f.eh() != 46848&0xFF00 {
			t.Fatal(dir, f.eh())
		}
		f.complete()
		if f.eh() != 100<<8 {
			t.Fatal(dir, f.eh())
		}
	}
}

// StepHueDownWrapsBelowZero, TestColorControlCommands.cpp:326.
func TestStepHueDownWrapsBelowZero(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.StepHue(cc.StepModeDown, 20, 10, none, none)
	f.complete()
	if f.eh() != 62976 {
		t.Fatal(f.eh())
	}
}

// MoveToHueAndSaturation, TestColorControlCommands.cpp:355.
func TestMoveToHueAndSaturation(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(100, 200, 10, none, none)
	f.complete()
	if f.eh() != 100<<8 || f.s.Color().Saturation != 200 {
		t.Fatal(f.s.Color())
	}
}

// EnhancedMoveToHueAndSaturationImmediateDoesNotDrift, TestColorControlCommands.cpp:377, with a
// legacy hue: TransitionTime 0 is a jump, not a rate move.
func TestMoveToHueAndSaturationImmediateDoesNotDrift(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(78, 50, 0, none, none)
	f.advance(100)
	if f.s.Color().Hue != 78 || f.s.Color().Saturation != 50 {
		t.Fatal(f.s.Color())
	}
	f.advance(2000)
	if f.s.Color().Hue != 78 {
		t.Fatal(f.s.Color())
	}
}

// MoveToColor, TestColorControlCommands.cpp:390.
func TestMoveToColor(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.MoveToColor(30000, 40000, 10, none, none)
	f.complete()
	if c := f.s.Color(); c.X != 30000 || c.Y != 40000 {
		t.Fatal(c)
	}
}

// StepColor, TestColorControlCommands.cpp:399.
func TestStepColor(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.StepColor(500, -500, 10, none, none)
	f.complete()
	if c := f.s.Color(); c.X != 1500 || c.Y != 1500 || st(f.s.StepColor(0, 0, 10, none, none)) != im.InvalidCommand {
		t.Fatal(c)
	}
}

// MoveColorRate, TestColorControlCommands.cpp:411.
func TestMoveColorRate(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.MoveColor(2000, -2000, none, none)
	f.complete()
	if c := f.s.Color(); c.X != MaxXY || c.Y != 0 || st(f.s.MoveColor(0, 0, none, none)) != im.Success {
		t.Fatal(c)
	}
}

// MoveColorTemperature, TestColorControlCommands.cpp:427.
func TestMoveColorTemperature(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	_ = f.s.MoveColorTemperature(cc.MoveModeUp, 50, 0, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != 400 {
		t.Fatal(f.s.Color())
	}
	_ = f.s.MoveColorTemperature(cc.MoveModeDown, 50, 0, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != 100 {
		t.Fatal(f.s.Color())
	}
}

// MoveColorTemperatureArrivesOnItsDeadline, TestColorControlCommands.cpp:445: the move ends at
// 996 ms, not on the next 100 ms tick.
func TestMoveColorTemperatureArrivesOnItsDeadline(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureColorTemperature, Initial: dm.Some(Color{Mode: ctMode, Mireds: 1}),
		PhysicalMinMireds: 1, PhysicalMaxMireds: MaxMireds}, nil)
	_ = f.s.MoveColorTemperature(cc.MoveModeUp, 65535, 0, 0, none, none)
	f.advance(900)
	if f.s.Color().Mireds >= MaxMireds {
		t.Fatal(f.s.Color())
	}
	f.advance(96)
	if f.s.Color().Mireds != MaxMireds {
		t.Fatal(f.s.Color())
	}
}

// StepColorTemperature, TestColorControlCommands.cpp:466.
func TestStepColorTemperature(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	_ = f.s.StepColorTemperature(cc.StepModeUp, 100, 10, 0, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != 350 {
		t.Fatal(f.s.Color())
	}
	_ = f.s.StepColorTemperature(cc.StepModeUp, 500, 10, 0, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != 400 {
		t.Fatal(f.s.Color())
	}
}

// MoveToColorTemperatureClampsToPhysicalRange, TestColorControlCommands.cpp:480.
func TestMoveToColorTemperatureClampsToPhysicalRange(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	for _, c := range [][2]uint16{{500, 400}, {50, 100}, {300, 300}} {
		_ = f.s.MoveToColorTemperature(c[0], 0, none, none)
		f.complete()
		if f.s.Color().Mireds != c[1] {
			t.Fatal(c, f.s.Color())
		}
	}
}

// ColorTemperatureMoveAndStepRejectCrossedFieldLimits, TestColorControlCommands.cpp:503.
func TestColorTemperatureMoveAndStepRejectCrossedFieldLimits(t *testing.T) {
	s := newFixture(t, ctCfg(), nil).s
	if st(s.MoveColorTemperature(cc.MoveModeUp, 50, 300, 200, none, none)) != im.ConstraintError ||
		st(s.StepColorTemperature(cc.StepModeUp, 10, 10, 300, 200, none, none)) != im.ConstraintError ||
		st(s.MoveColorTemperature(cc.MoveModeUp, 50, 300, 300, none, none)) != im.Success ||
		st(s.MoveColorTemperature(cc.MoveModeUp, 50, 300, 0, none, none)) != im.Success ||
		st(s.StepColorTemperature(cc.StepModeUp, 10, 10, 0, 200, none, none)) != im.Success {
		t.Fatal("field limits")
	}
}

// MoveToColorTemperatureAcceptsProtocolMaximum, TestColorControlCommands.cpp:519.
func TestMoveToColorTemperatureAcceptsProtocolMaximum(t *testing.T) {
	cfg := ctCfg()
	cfg.PhysicalMaxMireds = MaxMireds
	f := newFixture(t, cfg, nil)
	_ = f.s.MoveToColorTemperature(MaxMireds, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != MaxMireds || st(f.s.MoveToColorTemperature(MaxMireds+1, 0, none, none)) != im.ConstraintError {
		t.Fatal(f.s.Color())
	}
}

// TransitionInterpolatesOverTime, TestColorControlCommands.cpp:534.
func TestTransitionInterpolatesOverTime(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	_ = f.s.MoveToColorTemperature(400, 200, none, none)
	f.advance(10000)
	if m := f.s.Color().Mireds; m <= 250 || m >= 400 {
		t.Fatal(m)
	}
	f.complete()
	if f.s.Color().Mireds != 400 {
		t.Fatal(f.s.Color())
	}
}

// StopMoveStepFreezesTransition, TestColorControlCommands.cpp:583 (through Invoke).
func TestStopMoveStepFreezesTransition(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	_ = f.s.MoveToColorTemperature(400, 200, none, none)
	f.advance(10000)
	frozen := f.s.Color().Mireds
	if frozen <= 250 || frozen >= 400 {
		t.Fatal(frozen)
	}
	if _, err := et.Invoke(f.s, uint32(cc.CommandStopMoveStep), &cc.StopMoveStepRequest{}); err != nil {
		t.Fatal(err)
	}
	f.advance(60000)
	if f.s.Color().Mireds != frozen {
		t.Fatal(f.s.Color())
	}
}

// MoveToHueAndSaturationRejectsOutOfRange, TestColorControlCommands.cpp:643.
func TestMoveToHueAndSaturationRejectsOutOfRange(t *testing.T) {
	s := newFixture(t, hsCfg(), nil).s
	if st(s.MoveToHueAndSaturation(100, 255, 10, none, none)) != im.ConstraintError ||
		st(s.MoveToHueAndSaturation(100, 200, 65535, none, none)) != im.ConstraintError ||
		st(s.MoveToHueAndSaturation(100, 200, 10, none, none)) != im.Success {
		t.Fatal("ranges")
	}
}

// LegacyHueCommandsRejectHueAboveMax, TestColorControlCommands.cpp:655 (the legacy half) and
// HueCommandsRejectOutOfRangeTransitionTime, :734 (MoveToHue).
func TestLegacyHueCommandsRejectHueAboveMax(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	if st(f.s.MoveToHue(255, cc.DirectionShortest, 10, none, none)) != im.ConstraintError ||
		st(f.s.MoveToHueAndSaturation(255, 200, 10, none, none)) != im.ConstraintError ||
		st(f.s.MoveToHue(100, cc.DirectionShortest, 65535, none, none)) != im.ConstraintError {
		t.Fatal("accepted")
	}
	f.advance(1000)
	if f.s.Color().Hue != 10 || f.remaining() != 0 {
		t.Fatal(f.s.Color(), f.remaining())
	}
	if st(f.s.MoveToHue(254, cc.DirectionShortest, 10, none, none)) != im.Success ||
		st(f.s.MoveToHueAndSaturation(254, 200, 10, none, none)) != im.Success {
		t.Fatal("254 refused")
	}
}

// LegacyHueRateMoveSweepsThroughConstraintMax, TestColorControlCommands.cpp:703.
func TestLegacyHueRateMoveSweepsThroughConstraintMax(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	hue := func() uint64 { v, _, _ := et.ReadUint(f.s, uint32(cc.AttributeCurrentHue)); return v }
	_ = f.s.MoveHue(cc.MoveModeUp, 10, none, none)
	f.advance(24500)
	if hue() != MaxHue {
		t.Fatal(hue())
	}
	f.advance(50)
	if hue() != MaxHue {
		t.Fatal(hue())
	}
	f.advance(450)
	if hue() != 4 {
		t.Fatal(hue())
	}
}

// SlowRateMoveSaturatesRemainingTime, TestColorControlCommands.cpp:759.
func TestSlowRateMoveSaturatesRemainingTime(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.MoveColor(1, 0, none, none)
	if f.remaining() != 0xFFFE {
		t.Fatal(f.remaining())
	}
	f.advance(1000)
	if f.remaining() != 0xFFFE {
		t.Fatal(f.remaining())
	}
	g := newFixture(t, Config{Features: cc.FeatureColorTemperature, Initial: dm.Some(Color{Mode: ctMode, Mireds: 1}),
		PhysicalMinMireds: 1, PhysicalMaxMireds: 65279}, nil)
	_ = g.s.MoveColorTemperature(cc.MoveModeUp, 1, 0, 0, none, none)
	g.advance(1000)
	if g.remaining() != 0xFFFE {
		t.Fatal(g.remaining())
	}
}

// RemainingTimeCommandReportsOnlyOnLargeDelta, TestColorControlCommands.cpp:800.
func TestRemainingTimeCommandReportsOnlyOnLargeDelta(t *testing.T) {
	f := newFixture(t, hsCfg(), nil)
	rt := func() bool { return f.rec.Dirty(cc.ID, uint32(cc.AttributeRemainingTime)) }
	f.rec.Clear()
	_ = f.s.MoveToHue(100, cc.DirectionShortest, 5, none, none)
	if f.remaining() != 5 || rt() {
		t.Fatal("0 -> 5 reported")
	}
	f.rec.Clear()
	_ = f.s.MoveToHue(150, cc.DirectionShortest, 100, none, none)
	if !rt() {
		t.Fatal("5 -> 100 not reported")
	}
	f.rec.Clear()
	_ = f.s.MoveToHue(200, cc.DirectionShortest, 105, none, none)
	if f.remaining() != 105 || rt() {
		t.Fatal("100 -> 105 reported")
	}
	f.rec.Clear()
	_ = f.s.MoveHue(cc.MoveModeStop, 0, none, none)
	if f.remaining() != 0 || !rt() {
		t.Fatal("-> 0 not reported")
	}
}

// FreshCommandSetsRemainingTime, TestColorControlCommands.cpp:838.
func TestFreshCommandSetsRemainingTime(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.StepColor(500, -500, 30, none, none)
	if f.remaining() != 30 {
		t.Fatal(f.remaining())
	}
	_ = f.s.MoveColor(2000, -2000, none, none)
	if f.remaining() == 0 {
		t.Fatal(f.remaining())
	}
	g := newFixture(t, ctCfg(), nil)
	_ = g.s.MoveColorTemperature(cc.MoveModeUp, 50, 0, 0, none, none)
	if g.remaining() != 30 {
		t.Fatal(g.remaining())
	}
	_ = g.s.StepColorTemperature(cc.StepModeUp, 20, 15, 0, 0, none, none)
	if g.remaining() != 15 {
		t.Fatal(g.remaining())
	}
}

// StopResetsRemainingTime, TestColorControlCommands.cpp:870.
func TestStopResetsRemainingTime(t *testing.T) {
	ct := newFixture(t, ctCfg(), nil)
	_ = ct.s.MoveColorTemperature(cc.MoveModeUp, 50, 0, 0, none, none)
	_ = ct.s.MoveColorTemperature(cc.MoveModeStop, 0, 0, 0, none, none)
	xy := newFixture(t, xyCfg(), nil)
	_ = xy.s.MoveColor(2000, -2000, none, none)
	_ = xy.s.MoveColor(0, 0, none, none)
	hs := newFixture(t, hsCfg(), nil)
	_ = hs.s.MoveSaturation(cc.MoveModeUp, 50, none, none)
	if hs.remaining() == 0 {
		t.Fatal("no RemainingTime")
	}
	_ = hs.s.MoveSaturation(cc.MoveModeStop, 0, none, none)
	if ct.remaining() != 0 || xy.remaining() != 0 || hs.remaining() != 0 {
		t.Fatal(ct.remaining(), xy.remaining(), hs.remaining())
	}
}

// --- TestColorControlCoupling.cpp

type onOff struct{ on bool }

func (o *onOff) OnOff() bool { return o.on }

// CommandHandlerIsGatedWhileOff, TestColorControlCoupling.cpp:62.
func TestCommandHandlerIsGatedWhileOff(t *testing.T) {
	oo := &onOff{}
	cfg := ctCfg()
	cfg.OnOff = oo
	f := newFixture(t, cfg, nil)
	eio := cc.OptionsExecuteIfOff
	_ = f.s.MoveToColorTemperature(400, 10, none, none)
	f.complete()
	if f.s.Color().Mireds != 250 {
		t.Fatal("ran while off")
	}
	_ = f.s.MoveToColorTemperature(400, 10, eio, eio)
	f.complete()
	if f.s.Color().Mireds != 400 {
		t.Fatal("ExecuteIfOff ignored")
	}
	oo.on = true
	_ = f.s.MoveToColorTemperature(200, 10, none, none)
	f.complete()
	if f.s.Color().Mireds != 200 {
		t.Fatal("did not run while on")
	}
}

// InvalidArgumentsRejectedWhileOff, TestColorControlCoupling.cpp:102 (CT and HS features so
// each command is accepted).
func TestInvalidArgumentsRejectedWhileOff(t *testing.T) {
	cfg := ctCfg()
	cfg.Features |= cc.FeatureHueSaturation
	cfg.OnOff = &onOff{}
	s := newFixture(t, cfg, nil).s
	if st(s.MoveHue(cc.MoveModeUp, 0, none, none)) != im.InvalidCommand ||
		st(s.MoveSaturation(cc.MoveModeUp, 0, none, none)) != im.InvalidCommand ||
		st(s.MoveColorTemperature(cc.MoveModeUp, 0, 0, 0, none, none)) != im.InvalidCommand ||
		st(s.MoveToColorTemperature(300, 0xFFFF, none, none)) != im.ConstraintError {
		t.Fatal("masked as success")
	}
}

// ShouldExecuteIfOffWithoutInjectionAlwaysExecutes, TestColorControlCoupling.cpp:127.
func TestShouldExecuteIfOffWithoutInjectionAlwaysExecutes(t *testing.T) {
	if !newFixture(t, ctCfg(), nil).s.executeIfOff(none, none) {
		t.Fatal("gated without On/Off")
	}
}

// CoupleColorTempToLevelMapsLevelToColorTemp, TestColorControlCoupling.cpp:141.
func TestCoupleColorTempToLevelMapsLevelToColorTemp(t *testing.T) {
	cfg := ctCfg()
	cfg.CoupleMinMireds = 150
	f := newFixture(t, cfg, nil)
	f.s.CoupleColorTempToLevel(254)
	f.complete()
	if f.s.Color().Mireds != 150 {
		t.Fatal(f.s.Color())
	}
	f.s.CoupleColorTempToLevel(1)
	f.complete()
	if f.s.Color().Mireds != 400 {
		t.Fatal(f.s.Color())
	}
}

// CoupleColorTempToLevelIsNoOpOutsideColorTempMode, TestColorControlCoupling.cpp:164.
func TestCoupleColorTempToLevelIsNoOpOutsideColorTempMode(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureXY, Initial: dm.Some(Color{Mode: xyMode, X: 100, Y: 200})}, nil)
	f.s.CoupleColorTempToLevel(254)
	f.complete()
	if c := f.s.Color(); c.Mode != xyMode || c.X != 100 || c.Y != 200 {
		t.Fatal(c)
	}
}

// --- TestColorControlPersistence.cpp

// reboot drives a server, lets it settle, and starts a second one on the same storage.
func reboot(t *testing.T, cfg Config, drive func(*Server) error) *Server {
	t.Helper()
	f := newFixture(t, cfg, nil)
	if err := drive(f.s); err != nil {
		t.Fatal(err)
	}
	f.complete()
	f.s.Stop()
	return newFixture(t, cfg, f.store).s
}

// ColorTemperatureSurvivesReboot, XyColorSurvivesReboot, HueSaturationSurvivesReboot,
// TestColorControlPersistence.cpp:113, :121, :132.
func TestColorSurvivesReboot(t *testing.T) {
	if b := reboot(t, ctCfg(), func(s *Server) error { return s.MoveToColorTemperature(350, 10, none, none) }); b.Color() != (Color{Mode: ctMode, Mireds: 350}) {
		t.Fatal(b.Color())
	}
	if b := reboot(t, xyCfg(), func(s *Server) error { return s.MoveToColor(30000, 40000, 10, none, none) }); b.Color() != (Color{Mode: xyMode, X: 30000, Y: 40000}) {
		t.Fatal(b.Color())
	}
	if b := reboot(t, hsCfg(), func(s *Server) error { return s.MoveToHueAndSaturation(100, 200, 10, none, none) }); b.Color() != (Color{Mode: hsMode, Hue: 100, Saturation: 200}) {
		t.Fatal(b.Color())
	}
}

// FirstBootModeFollowsFeatureMap, TestColorControlPersistence.cpp:146 (no configured color).
func TestFirstBootModeFollowsFeatureMap(t *testing.T) {
	for f, want := range map[cc.Feature]cc.ColorModeEnum{cc.FeatureHueSaturation: hsMode, cc.FeatureXY: xyMode, cc.FeatureColorTemperature: ctMode} {
		if m := newFixture(t, Config{Features: f}, nil).s.Mode(); m != want {
			t.Fatal(f, m)
		}
	}
}

// StoredModeOutranksConfiguredColorAlternative, TestColorControlPersistence.cpp:165.
func TestStoredModeOutranksConfiguredColorAlternative(t *testing.T) {
	cfg := Config{Features: cc.FeatureHueSaturation | cc.FeatureColorTemperature, Initial: dm.Some(Color{Mode: hsMode, Hue: 10, Saturation: 20}),
		PhysicalMinMireds: 100, PhysicalMaxMireds: 400}
	if b := reboot(t, cfg, func(s *Server) error { return s.MoveToColorTemperature(350, 10, none, none) }); b.Color() != (Color{Mode: ctMode, Mireds: 350}) {
		t.Fatal(b.Color())
	}
}

// FirstBootKeepsConfiguredColor, TestColorControlPersistence.cpp:182.
func TestFirstBootKeepsConfiguredColor(t *testing.T) {
	if c := newFixture(t, hsCfg(), nil).s.Color(); c.Hue != 10 || c.Saturation != 20 {
		t.Fatal(c)
	}
	if c := newFixture(t, xyCfg(), nil).s.Color(); c.X != 1000 || c.Y != 2000 {
		t.Fatal(c)
	}
}

// StopFreezesAndPersistsCurrentValue, TestColorControlPersistence.cpp:201.
func TestStopFreezesAndPersistsCurrentValue(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	_ = f.s.MoveToColorTemperature(400, 200, none, none)
	f.advance(10000)
	frozen := f.s.Color().Mireds
	_ = f.s.MoveColorTemperature(cc.MoveModeStop, 0, 0, 0, none, none)
	f.s.Stop()
	if b := newFixture(t, ctCfg(), f.store).s; b.Color().Mireds != frozen {
		t.Fatal(b.Color(), frozen)
	}
}

// IdleStopDoesNotWriteNvm, TestColorControlPersistence.cpp:226.
func TestIdleStopDoesNotWriteNvm(t *testing.T) {
	keys := func(m *storage.Memory) int { k, _ := m.Keys(); return len(k) }
	f := newFixture(t, hsCfg(), nil)
	if keys(f.store) != 0 {
		t.Fatal("start wrote")
	}
	_ = f.s.StopMoveStep(none, none)
	_ = f.s.StopMoveStep(none, none)
	_ = f.s.MoveHue(cc.MoveModeStop, 0, none, none)
	_ = f.s.MoveSaturation(cc.MoveModeStop, 0, none, none)
	if keys(f.store) != 0 {
		t.Fatal("idle stop wrote")
	}
	_ = f.s.MoveToSaturation(200, 200, none, none)
	f.advance(10000)
	_ = f.s.StopMoveStep(none, none)
	if keys(f.store) == 0 {
		t.Fatal("stop did not store")
	}
	g := newFixture(t, xyCfg(), nil)
	_ = g.s.MoveColor(0, 0, none, none)
	_ = g.s.MoveColor(0, 0, none, none)
	if keys(g.store) != 0 {
		t.Fatal("idle MoveColor stop wrote")
	}
	_ = g.s.MoveColor(100, 100, none, none)
	g.advance(10000)
	_ = g.s.MoveColor(0, 0, none, none)
	if keys(g.store) == 0 {
		t.Fatal("MoveColor stop did not store")
	}
}

// StartUpColorTemperatureWriteSurvivesReboot, TestColorControlPersistence.cpp:271.
func TestStartUpColorTemperatureWriteSurvivesReboot(t *testing.T) {
	f := newFixture(t, ctCfg(), nil)
	if err := et.WriteUint(f.s, uint32(cc.AttributeStartUpColorTemperatureMireds), 320); err != nil {
		t.Fatal(err)
	}
	f.s.Stop()
	if b := newFixture(t, ctCfg(), f.store).s; b.Color() != (Color{Mode: ctMode, Mireds: 320}) {
		t.Fatal(b.Color())
	}
}

// StartUpColorTemperatureIsPersistedForTheFollowingNullBoot, TestColorControlPersistence.cpp:297.
func TestStartUpColorTemperatureIsPersistedForTheFollowingNullBoot(t *testing.T) {
	cfg := Config{Features: cc.FeatureHueSaturation | cc.FeatureColorTemperature, Initial: dm.Some(Color{Mode: hsMode, Hue: 10, Saturation: 20}),
		PhysicalMinMireds: 100, PhysicalMaxMireds: 400, StartUpMireds: dm.NonNull[uint16](300)}
	f := newFixture(t, cfg, nil)
	if f.s.Color() != (Color{Mode: ctMode, Mireds: 300}) {
		t.Fatal(f.s.Color())
	}
	if err := et.WriteNull(f.s, uint32(cc.AttributeStartUpColorTemperatureMireds)); err != nil {
		t.Fatal(err)
	}
	cfg.StartUpMireds = dm.NonNull[uint16](200)
	f.s.Stop()
	if b := newFixture(t, cfg, f.store).s; b.Color() != (Color{Mode: ctMode, Mireds: 300}) {
		t.Fatal(b.Color())
	}
}

// --- TestColorControlScenes.cpp

func xyScene(x, y uint16, extra ...sm.AttributeValuePairStruct) []sm.AttributeValuePairStruct {
	return append(extra, pair16(cc.AttributeCurrentX, x), pair16(cc.AttributeCurrentY, y),
		pair8(cc.AttributeEnhancedColorMode, uint8(cc.EnhancedColorModeCurrentXAndCurrentY)))
}

// SerializeSaveCapturesLiveColor, TestColorControlScenes.cpp:76.
func TestSerializeSaveCapturesLiveColor(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureXY}, nil)
	_ = f.s.MoveToColor(30000, 40000, 0, none, none)
	f.complete()
	got := f.s.SceneSave()
	want := xyScene(30000, 40000)
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%+v", got)
		}
	}
}

// ApplySceneDrivesColorToSavedTarget, TestColorControlScenes.cpp:129, and
// ApplySceneIgnoresUnknownAttributePairs, :167.
func TestApplySceneDrivesColorToSavedTarget(t *testing.T) {
	unknown := sm.AttributeValuePairStruct{AttributeID: 0x9999, ValueUnsigned8: dm.Some[uint8](1)}
	for _, pairs := range [][]sm.AttributeValuePairStruct{xyScene(100, 200), xyScene(100, 200, unknown)} {
		f := newFixture(t, Config{Features: cc.FeatureXY}, nil)
		_ = f.s.MoveToColor(30000, 40000, 0, none, none)
		f.complete()
		if err := f.s.SceneApply(pairs, 0); err != nil {
			t.Fatal(err)
		}
		f.complete()
		if c := f.s.Color(); c.X != 100 || c.Y != 200 {
			t.Fatal(c)
		}
	}
}

// ApplySceneIgnoresAllPairsWhenFeatureUnsupported, TestColorControlScenes.cpp:206.
func TestApplySceneIgnoresAllPairsWhenFeatureUnsupported(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureXY}, nil)
	_ = f.s.MoveToColor(30000, 40000, 0, none, none)
	f.complete()
	if err := f.s.SceneApply([]sm.AttributeValuePairStruct{pair8(cc.AttributeCurrentHue, 200), pair8(cc.AttributeCurrentSaturation, 150)}, 0); err != nil {
		t.Fatal(err)
	}
	f.complete()
	if c := f.s.Color(); c != (Color{Mode: xyMode, X: 30000, Y: 40000}) {
		t.Fatal(c)
	}
}

// ApplySceneIgnoresAllPairsOnHueSaturationEndpoint, TestColorControlScenes.cpp:240.
func TestApplySceneIgnoresAllPairsOnHueSaturationEndpoint(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureHueSaturation}, nil)
	_ = f.s.MoveToHueAndSaturation(200, 150, 0, none, none)
	f.complete()
	if err := f.s.SceneApply([]sm.AttributeValuePairStruct{pair16(cc.AttributeCurrentX, 100), pair16(cc.AttributeCurrentY, 200)}, 0); err != nil {
		t.Fatal(err)
	}
	f.complete()
	if c := f.s.Color(); c != (Color{Mode: hsMode, Hue: 200, Saturation: 150}) {
		t.Fatal(c)
	}
}

// ApplySceneSaturatesRemainingTime, TestColorControlScenes.cpp:276.
func TestApplySceneSaturatesRemainingTime(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureXY}, nil)
	if err := f.s.SceneApply(xyScene(100, 200), 60000*time.Second); err != nil {
		t.Fatal(err)
	}
	if f.remaining() != 0xFFFE {
		t.Fatal(f.remaining())
	}
}

// ApplySceneIgnoresColorLoopWithoutFeature, TestColorControlScenes.cpp:311.
func TestApplySceneIgnoresColorLoopWithoutFeature(t *testing.T) {
	f := newFixture(t, Config{Features: cc.FeatureXY}, nil)
	_ = f.s.MoveToColor(30000, 40000, 0, none, none)
	f.complete()
	if err := f.s.SceneApply(xyScene(100, 200, pair8(cc.AttributeColorLoopActive, 1)), 0); err != nil {
		t.Fatal(err)
	}
	f.complete()
	if c := f.s.Color(); c != (Color{Mode: xyMode, X: 100, Y: 200}) {
		t.Fatal(c)
	}
}

// SerializeAddRejectsModeMissingAllRequiredAttributes, TestColorControlScenes.cpp:448, and
// SerializeAddRejectsModeWithPartialAttributes, :482.
func TestSerializeAddRejectsModeWithoutItsAttributes(t *testing.T) {
	s := newFixture(t, Config{Features: Supported}, nil).s
	mode := func(m cc.EnhancedColorModeEnum) sm.AttributeValuePairStruct {
		return pair8(cc.AttributeEnhancedColorMode, uint8(m))
	}
	cases := [][]sm.AttributeValuePairStruct{
		{mode(cc.EnhancedColorModeColorTemperatureMireds)},
		{mode(cc.EnhancedColorModeCurrentXAndCurrentY)},
		{mode(cc.EnhancedColorModeCurrentHueAndCurrentSaturation)},
		{mode(cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation)},
		{mode(cc.EnhancedColorModeCurrentXAndCurrentY), pair16(cc.AttributeCurrentX, 1)},
		{mode(cc.EnhancedColorModeCurrentXAndCurrentY), pair16(cc.AttributeCurrentY, 1)},
		{mode(cc.EnhancedColorModeCurrentHueAndCurrentSaturation), pair8(cc.AttributeCurrentHue, 1)},
		{mode(cc.EnhancedColorModeCurrentHueAndCurrentSaturation), pair8(cc.AttributeCurrentSaturation, 1)},
		{mode(cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation), pair16(cc.AttributeEnhancedCurrentHue, 1)},
		{mode(cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation), pair8(cc.AttributeCurrentSaturation, 1)},
	}
	for i, c := range cases {
		if s.SceneValidate(c) == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

// SerializeAddRejectsOutOfRangeColorLoopDirection, TestColorControlScenes.cpp:573, and
// SerializeAddRejectsOutOfRangeCurrentHue, :607.
func TestSerializeAddRejectsOutOfRangeValues(t *testing.T) {
	s := newFixture(t, Config{Features: Supported}, nil).s
	for v, ok := range map[uint8]bool{0: true, 1: true, 2: false} {
		if err := s.SceneValidate([]sm.AttributeValuePairStruct{pair8(cc.AttributeColorLoopDirection, v)}); (err == nil) != ok {
			t.Errorf("direction %d: %v", v, err)
		}
	}
	for v, ok := range map[uint8]bool{0: true, 254: true, 255: false} {
		if err := s.SceneValidate([]sm.AttributeValuePairStruct{pair8(cc.AttributeCurrentHue, v)}); (err == nil) != ok {
			t.Errorf("hue %d: %v", v, err)
		}
	}
}

// ApplySceneRejectsOutOfRangeMode, TestColorControlScenes.cpp:635, and
// ApplySceneRejectsUnsupportedMode, :655.
func TestApplySceneRejectsBadMode(t *testing.T) {
	s := newFixture(t, Config{Features: cc.FeatureXY}, nil).s
	if s.SceneApply([]sm.AttributeValuePairStruct{pair8(cc.AttributeEnhancedColorMode, 4)}, 0) == nil {
		t.Fatal("mode 4 applied")
	}
	if s.SceneApply([]sm.AttributeValuePairStruct{pair16(cc.AttributeColorTemperatureMireds, 250),
		pair8(cc.AttributeEnhancedColorMode, uint8(cc.EnhancedColorModeColorTemperatureMireds))}, 0) == nil {
		t.Fatal("CT applied on an XY endpoint")
	}
}

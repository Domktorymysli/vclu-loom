package fancontrol

// Ports of connectedhomeip src/app/clusters/fan-control-server/tests/TestFanControlCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests). Each test names
// the CHIP test and line. CHIP's delegate OnFanDriveStateChanged is our Output; Rocking, Wind and
// AirflowDirection are not implemented, so their cases check that the attributes are absent.

import (
	"errors"
	"testing"

	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type fixture struct {
	t    *testing.T
	s    *Server
	env  *endpoint.Env
	rec  *et.Recorder
	outs []Setting // values the Output got
	fail error     // the Output's next result
}

func newFixture(t *testing.T, cfg Config, store storage.Store) *fixture {
	t.Helper()
	env, _, rec := et.Env(store)
	f := &fixture{t: t, env: env, rec: rec}
	cfg.Output = func(v Setting) error {
		f.outs = append(f.outs, v)
		return f.fail
	}
	f.s = New(env, cfg)
	return f
}

// CHIP's fixtures: MakeTestConfig (OffLowHigh) and its variants.
var (
	cfgOffLowHigh   = Config{Sequence: fc.FanModeSequenceOffLowHigh}
	cfgStep         = Config{Sequence: fc.FanModeSequenceOffLowHigh, Step: true}
	cfgMultiSpeed   = Config{Sequence: fc.FanModeSequenceOffLowHigh, SpeedMax: 10}
	cfgAuto         = Config{Sequence: fc.FanModeSequenceOffLowHighAuto}
	cfgSpeedAuto    = Config{Sequence: fc.FanModeSequenceOffLowHighAuto, SpeedMax: 10}
	cfgOffHigh      = Config{Sequence: fc.FanModeSequenceOffHigh}
	cfgOffHighAuto  = Config{Sequence: fc.FanModeSequenceOffHighAuto}
	cfgOffLowMedHi  = Config{Sequence: fc.FanModeSequenceOffLowMedHigh}
	attrFanMode     = uint32(fc.AttributeFanMode)
	attrPercent     = uint32(fc.AttributePercentSetting)
	attrPercentCur  = uint32(fc.AttributePercentCurrent)
	attrSpeed       = uint32(fc.AttributeSpeedSetting)
	attrSpeedCur    = uint32(fc.AttributeSpeedCurrent)
	attrRockSetting = uint32(fc.AttributeRockSetting)
	attrWindSetting = uint32(fc.AttributeWindSetting)
	attrAirflow     = uint32(fc.AttributeAirflowDirection)
)

func (f *fixture) write(attr uint32, v uint64) error { return et.WriteUint(f.s, attr, v) }

func (f *fixture) mustWrite(attr uint32, v uint64) {
	f.t.Helper()
	if err := f.write(attr, v); err != nil {
		f.t.Fatalf("write %#x = %d: %v", attr, v, err)
	}
}

// read returns an attribute; null is -1.
func (f *fixture) read(attr uint32) int {
	f.t.Helper()
	v, ok, err := et.ReadUint(f.s, attr)
	if err != nil {
		f.t.Fatalf("read %#x: %v", attr, err)
	}
	if !ok {
		return -1
	}
	return int(v)
}

func (f *fixture) expect(attr uint32, want int) {
	f.t.Helper()
	if got := f.read(attr); got != want {
		f.t.Errorf("attribute %#x = %d, want %d", attr, got, want)
	}
}

func storeFanMode(t *testing.T, m fc.FanModeEnum) storage.Store {
	st := storage.NewMemory()
	env, _, _ := et.Env(st)
	b := endpoint.NewBase(env, fc.ID)
	if err := b.Save(attrFanMode, []byte{byte(m)}); err != nil {
		t.Fatal(err)
	}
	return st
}

// :214 StartupRestoresFanModeFromStorage: one drive notification at start.
func TestCHIPStartupRestoresFanMode(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, storeFanMode(t, fc.FanModeHigh))
	if len(f.outs) != 1 {
		t.Errorf("%d outputs at start", len(f.outs))
	}
	f.expect(attrFanMode, int(fc.FanModeHigh))
	f.expect(attrPercent, 100)
}

// :237 StartupInvalidPersistedFanMode_FallsBackToOff.
func TestCHIPStartupInvalidFanMode(t *testing.T) {
	f := newFixture(t, cfgOffHigh, storeFanMode(t, fc.FanModeLow))
	f.expect(attrFanMode, int(fc.FanModeOff))
}

// :258 AttributeList, :269 ReadGlobalAttributes.
func TestCHIPAttributeList(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, []uint32{0, 1, 2, 3}) {
		t.Errorf("attributes %v", got)
	}
	if f.s.Info().Revision != fc.Revision || f.s.Info().FeatureMap != 0 || len(f.s.Info().Accepted) != 0 {
		t.Errorf("revision %d, features %#x, commands %v", f.s.Info().Revision, f.s.Info().FeatureMap, f.s.Info().Accepted)
	}
	m := newFixture(t, cfgMultiSpeed, nil)
	if got := et.AttributeIDs(m.s); !et.SameSet(got, []uint32{0, 1, 2, 3, 4, 5, 6}) {
		t.Errorf("MultiSpeed attributes %v", got)
	}
}

// :282-:322 the FeatureMap of each configuration.
func TestCHIPFeatureMap(t *testing.T) {
	for _, c := range []struct {
		line string
		cfg  Config
		want fc.Feature
	}{
		{":282", cfgStep, fc.FeatureStep},
		{":290", cfgMultiSpeed, fc.FeatureMultiSpeed},
		{":298", cfgAuto, fc.FeatureAuto},
		{":306", cfgSpeedAuto, fc.FeatureMultiSpeed | fc.FeatureAuto},
		{":314", cfgOffHigh, 0},
		{":322", cfgOffHighAuto, fc.FeatureAuto},
	} {
		if got := newFixture(t, c.cfg, nil).s.Info().FeatureMap; got != uint32(c.want) {
			t.Errorf("%s: FeatureMap %#x, want %#x", c.line, got, c.want)
		}
	}
}

// :330 ReadFanMode, :339 SetFanMode_ReturnsConstraintError_WhenValueIsUnknown, :347 WriteFanMode.
func TestCHIPWriteFanMode(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	f.expect(attrFanMode, int(fc.FanModeOff))
	if err := f.write(attrFanMode, 7); !errors.Is(err, im.ConstraintError) {
		t.Errorf("unknown mode: %v", err)
	}
	f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	f.expect(attrFanMode, int(fc.FanModeHigh))
}

// :358 WritePercentSetting, :372 WritePercentSettingNull_ReturnsInvalidInState_WhenNotInAuto.
func TestCHIPWritePercentSetting(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	f.mustWrite(attrPercent, 50)
	f.expect(attrPercent, 50)
	if err := et.WriteNull(f.s, attrPercent); !errors.Is(err, im.InvalidInState) {
		t.Errorf("null outside Auto: %v", err)
	}
	f.expect(attrPercent, 50)
	if err := f.write(attrPercent, 101); !errors.Is(err, im.ConstraintError) {
		t.Errorf("101: %v", err)
	}
}

// :390 WritePercentSettingNull_WhenAlreadyNull_Succeeds.
func TestCHIPWritePercentNullInAuto(t *testing.T) {
	f := newFixture(t, cfgSpeedAuto, nil)
	f.mustWrite(attrPercent, 50)
	f.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	f.expect(attrPercent, -1)
	if err := et.WriteNull(f.s, attrPercent); err != nil {
		t.Errorf("null in Auto: %v", err)
	}
	f.expect(attrPercent, -1)
}

// :410 WriteSpeedSettingNull_ReturnsInvalidInState_WhenNotInAuto.
func TestCHIPWriteSpeedNull(t *testing.T) {
	f := newFixture(t, cfgMultiSpeed, nil)
	f.mustWrite(attrSpeed, 5)
	if err := et.WriteNull(f.s, attrSpeed); !errors.Is(err, im.InvalidInState) {
		t.Errorf("null outside Auto: %v", err)
	}
	f.expect(attrSpeed, 5)
}

// :428 StepCommandUnsupportedWithoutFeature, :442 StepCommandSupportedWithFeature.
func TestCHIPStepFeature(t *testing.T) {
	req := &fc.StepRequest{Direction: fc.StepDirectionIncrease}
	if _, err := et.Invoke(newFixture(t, cfgOffLowHigh, nil).s, uint32(fc.CommandStep), req); err == nil {
		t.Error("Step without the feature succeeded")
	}
	if _, err := et.Invoke(newFixture(t, cfgStep, nil).s, uint32(fc.CommandStep), req); err != nil {
		t.Errorf("Step: %v", err)
	}
}

// :456 FanModeOff_ZeroesPercentSettingAndSpeedSetting.
func TestCHIPFanModeOff(t *testing.T) {
	f := newFixture(t, cfgMultiSpeed, nil)
	f.mustWrite(attrPercent, 50)
	f.mustWrite(attrFanMode, uint64(fc.FanModeOff))
	f.expect(attrPercent, 0)
	f.expect(attrSpeed, 0)
}

// :477 FanModeAuto_NullsPercentSettingAndSpeedSetting. PercentCurrent and SpeedCurrent stay at
// the last value the fan took (50 %, speed 5), as CHIP leaves them to the application in Auto.
func TestCHIPFanModeAuto(t *testing.T) {
	f := newFixture(t, cfgSpeedAuto, nil)
	f.mustWrite(attrPercent, 50)
	f.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	f.expect(attrPercent, -1)
	f.expect(attrSpeed, -1)
	f.expect(attrPercentCur, 50)
	f.expect(attrSpeedCur, 5)
}

// :504 PercentSettingZero_SetsFanModeOff, :519 SpeedSettingZero_SetsFanModeOff.
func TestCHIPSettingZeroIsOff(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	f.mustWrite(attrPercent, 0)
	f.expect(attrFanMode, int(fc.FanModeOff))

	m := newFixture(t, cfgMultiSpeed, nil)
	m.mustWrite(attrPercent, 50)
	m.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	m.mustWrite(attrSpeed, 0)
	m.expect(attrFanMode, int(fc.FanModeOff))
}

// :537 SetSpeedSetting_ReturnsConstraintError_WhenValueExceedsSpeedMax, :547
// PercentSettingUpdatesSpeedSetting, :561 SpeedSettingUpdatesPercentSetting.
func TestCHIPSpeedAndPercent(t *testing.T) {
	f := newFixture(t, cfgMultiSpeed, nil)
	if err := f.write(attrSpeed, 11); !errors.Is(err, im.ConstraintError) {
		t.Errorf("speed 11: %v", err)
	}
	f.mustWrite(attrPercent, 50)
	f.expect(attrSpeed, 5)

	g := newFixture(t, cfgMultiSpeed, nil)
	g.mustWrite(attrSpeed, 5)
	g.expect(attrPercent, 50)
}

// :575 FanModeOn_MapsToHigh, :586 and :608 FanModeSmart_MapsToAuto, :597 FanModeSmart_MapsToHigh_WhenAutoNotSupported.
func TestCHIPDeprecatedModes(t *testing.T) {
	for _, c := range []struct {
		line       string
		cfg        Config
		write, got fc.FanModeEnum
	}{
		{":575", cfgOffLowHigh, fc.FanModeOn, fc.FanModeHigh},
		{":586", cfgAuto, fc.FanModeSmart, fc.FanModeAuto},
		{":597", cfgOffLowHigh, fc.FanModeSmart, fc.FanModeHigh},
		{":608", cfgOffHighAuto, fc.FanModeSmart, fc.FanModeAuto},
	} {
		f := newFixture(t, c.cfg, nil)
		if err := f.write(attrFanMode, uint64(c.write)); err != nil {
			t.Errorf("%s: %v", c.line, err)
		}
		if got := f.read(attrFanMode); got != int(c.got) {
			t.Errorf("%s: FanMode %d, want %d", c.line, got, c.got)
		}
	}
}

// :619-:662 FanMode against FanModeSequence. Disagree: CHIP answers INVALID_IN_STATE for a mode
// outside the sequence (its TODO for matter-test-scripts#780); 4.4.6.1 asks CONSTRAINT_ERROR.
func TestCHIPModeSequence(t *testing.T) {
	for _, c := range []struct {
		line string
		cfg  Config
		mode fc.FanModeEnum
		err  error
	}{
		{":619", cfgOffHigh, fc.FanModeLow, im.ConstraintError},
		{":627", cfgOffHigh, fc.FanModeMedium, im.ConstraintError},
		{":635", cfgOffHighAuto, fc.FanModeAuto, nil},
		{":646", cfgOffLowHigh, fc.FanModeAuto, im.ConstraintError},
		{":654", cfgOffLowHigh, fc.FanModeMedium, im.ConstraintError},
		{":662", cfgOffLowMedHi, fc.FanModeLow, nil},
		{":662", cfgOffLowMedHi, fc.FanModeMedium, nil},
	} {
		f := newFixture(t, c.cfg, nil)
		if err := f.write(attrFanMode, uint64(c.mode)); !errors.Is(err, c.err) {
			t.Errorf("%s: mode %d: %v, want %v", c.line, c.mode, err, c.err)
		}
		if c.err == nil && f.read(attrFanMode) != int(c.mode) {
			t.Errorf("%s: FanMode %d", c.line, f.read(attrFanMode))
		}
	}
}

// :676, :685: RockSetting and WindSetting without their features. :694-:736 (Rocking, Wind,
// AirflowDirection) are not applicable: those features are not implemented.
func TestCHIPUnsupportedSettings(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	for _, a := range []uint32{attrRockSetting, attrWindSetting, attrAirflow} {
		if err := f.write(a, 1); !errors.Is(err, im.UnsupportedAttribute) {
			t.Errorf("write %#x: %v", a, err)
		}
	}
}

// :744 WritePercentSetting_NotifiesDelegate, :790 WritePercentSettingSameValue_DoesNotNotifyDelegateAgain,
// :810 WriteFanModeSameValue_DoesNotNotifyDelegateAgain.
func TestCHIPOutputOncePerChange(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	f.outs = nil
	f.mustWrite(attrPercent, 40)
	f.mustWrite(attrPercent, 40)
	if len(f.outs) != 1 || f.outs[0] != (Setting{Mode: fc.FanModeLow, Percent: some(40)}) {
		t.Errorf("outputs %+v", f.outs)
	}
	f.outs = nil
	f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	if len(f.outs) != 1 || f.outs[0] != (Setting{Mode: fc.FanModeHigh, Percent: some(100)}) {
		t.Errorf("outputs %+v", f.outs)
	}
}

// :830 WritePercentSettingToZero_NotifiesFanDriveStateOnce, :853 WriteSpeedSettingToZero_NotifiesFanDriveStateOnce.
func TestCHIPZeroOutputOnce(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	f.mustWrite(attrPercent, 80)
	f.outs = nil
	f.mustWrite(attrPercent, 0)
	if len(f.outs) != 1 || f.outs[0].Mode != fc.FanModeOff {
		t.Errorf("outputs %+v", f.outs)
	}

	m := newFixture(t, cfgMultiSpeed, nil)
	m.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	m.mustWrite(attrPercent, 50)
	m.outs = nil
	m.mustWrite(attrSpeed, 0)
	if len(m.outs) != 1 || m.outs[0] != (Setting{Mode: fc.FanModeOff, Percent: some(0), Speed: some(0)}) {
		t.Errorf("outputs %+v", m.outs)
	}
}

// :767 NestedSetPercentFromDelegate_IsIgnoredAndSuppressesNotify is not applicable: the Output
// runs outside the loop (architecture decision 1), a Report from it is applied after the write.

// TC_FAN_3_1: every PercentSetting from 1 to 100 and back to 0 is accepted and moves FanMode,
// SpeedSetting and the currents monotonically; so does FanMode Off..High and back.
func TestFAN31Progression(t *testing.T) {
	for _, cfg := range []Config{cfgOffLowMedHi, cfgMultiSpeed, cfgOffHigh, {Sequence: fc.FanModeSequenceOffLowMedHighAuto, SpeedMax: 10}} {
		f := newFixture(t, cfg, nil)
		attrs := []uint32{attrFanMode, attrPercent, attrPercentCur}
		if cfg.SpeedMax > 0 {
			attrs = append(attrs, attrSpeed, attrSpeedCur)
		}
		monotonic := func(name string, up bool, values func(uint64) error, from, to int) {
			t.Helper()
			last := map[uint32]int{}
			for _, a := range attrs {
				last[a] = f.read(a)
			}
			step := 1
			if !up {
				step = -1
			}
			for v := from; v != to+step; v += step {
				if err := values(uint64(v)); err != nil {
					t.Fatalf("%v %s %d: %v", cfg, name, v, err)
				}
				for _, a := range attrs {
					got := f.read(a)
					if up && got < last[a] || !up && got > last[a] {
						t.Errorf("%v %s %d: attribute %#x went %d -> %d", cfg, name, v, a, last[a], got)
					}
					last[a] = got
				}
			}
		}
		f.mustWrite(attrFanMode, uint64(fc.FanModeOff))
		monotonic("PercentSetting", true, func(v uint64) error { return f.write(attrPercent, v) }, 1, 100)
		f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
		monotonic("PercentSetting", false, func(v uint64) error { return f.write(attrPercent, v) }, 99, 0)
		modes := map[fc.FanModeSequenceEnum][]fc.FanModeEnum{
			fc.FanModeSequenceOffLowMedHigh: {0, 1, 2, 3}, fc.FanModeSequenceOffLowHigh: {0, 1, 3},
			fc.FanModeSequenceOffHigh: {0, 3}, fc.FanModeSequenceOffLowMedHighAuto: {0, 1, 2, 3},
		}[cfg.Sequence]
		write := func(i uint64) error { return f.write(attrFanMode, uint64(modes[i])) }
		f.mustWrite(attrFanMode, uint64(fc.FanModeOff))
		monotonic("FanMode", true, write, 1, len(modes)-1)
		monotonic("FanMode", false, write, len(modes)-2, 0)
	}
}

// TC_FAN_3_5 (Step, with MultiSpeed, SpeedMax 10) parts 2-9, as connectedhomeip's fan-stub.cpp HandleStep.
func TestFAN35Step(t *testing.T) {
	f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh, SpeedMax: 10, Step: true}, nil)
	step := func(dir fc.StepDirectionEnum, wrap, lowestOff bool) {
		t.Helper()
		req := &fc.StepRequest{Direction: dir, Wrap: dm.Some(wrap), LowestOff: dm.Some(lowestOff)}
		if _, err := et.Invoke(f.s, uint32(fc.CommandStep), req); err != nil {
			t.Fatalf("Step: %v", err)
		}
	}
	up, down := fc.StepDirectionIncrease, fc.StepDirectionDecrease
	f.mustWrite(attrPercent, 50)
	step(up, false, false)
	f.expect(attrPercentCur, 60) // 2d: higher
	f.mustWrite(attrPercent, 50)
	step(down, false, false)
	f.expect(attrPercentCur, 40) // 3d: lower
	for _, c := range []struct {
		part            string
		from            uint64
		dir             fc.StepDirectionEnum
		wrap, lowestOff bool
		speedAfter      int
	}{
		{"4", 10, up, false, false, 10},
		{"5", 10, up, true, false, 1},
		{"6", 10, up, true, true, 0},
		{"7", 1, down, false, false, 1},
		{"8", 1, down, true, false, 10},
		{"9", 0, down, true, true, 10},
	} {
		f.mustWrite(attrSpeed, c.from)
		step(c.dir, c.wrap, c.lowestOff)
		if got := f.read(attrSpeedCur); got != c.speedAfter {
			t.Errorf("part %s: SpeedCurrent %d, want %d", c.part, got, c.speedAfter)
		}
	}
	// Without MultiSpeed Step walks the speed modes of the sequence (4.4.7.1, its example).
	p := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowMedHighAuto, Step: true}, nil)
	stepP := func(dir fc.StepDirectionEnum, wrap, lowestOff bool, want fc.FanModeEnum) {
		t.Helper()
		req := &fc.StepRequest{Direction: dir, Wrap: dm.Some(wrap), LowestOff: dm.Some(lowestOff)}
		if _, err := et.Invoke(p.s, uint32(fc.CommandStep), req); err != nil {
			t.Fatal(err)
		}
		if got := p.read(attrFanMode); got != int(want) {
			t.Errorf("step %d wrap %v lowestOff %v: mode %d, want %d", dir, wrap, lowestOff, got, want)
		}
	}
	p.mustWrite(attrPercent, 45) // Medium
	stepP(up, false, true, fc.FanModeHigh)
	p.expect(attrPercent, 100)
	stepP(up, false, true, fc.FanModeHigh)
	stepP(up, true, false, fc.FanModeLow)
	stepP(down, false, true, fc.FanModeOff)
	stepP(down, false, false, fc.FanModeLow)
	stepP(down, true, false, fc.FanModeHigh)
	p.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	stepP(up, false, true, fc.FanModeLow)
	p.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	stepP(down, false, true, fc.FanModeOff)
	if _, err := et.Invoke(p.s, uint32(fc.CommandStep), &fc.StepRequest{Direction: 2}); !errors.Is(err, im.ConstraintError) {
		t.Errorf("direction 2: %v", err)
	}
}

// A failed Output reverts the setting to the last value the fan took; the currents do not move.
func TestOutputFailureReverts(t *testing.T) {
	f := newFixture(t, cfgOffLowMedHi, nil)
	f.mustWrite(attrPercent, 40)
	f.fail = errors.New("bus down")
	f.rec.Clear()
	f.mustWrite(attrPercent, 90) // a write is answered at once (writes cannot wait, see CONFORMANCE.md)
	f.expect(attrPercent, 40)
	f.expect(attrFanMode, int(fc.FanModeMedium))
	f.expect(attrPercentCur, 40)
	if !f.rec.Dirty(fc.ID, attrPercent) {
		t.Error("revert not reported")
	}
	// A failed Step is answered with FAILURE.
	g := newFixture(t, cfgStep, nil)
	g.fail = errors.New("bus down")
	if _, err := et.Invoke(g.s, uint32(fc.CommandStep), &fc.StepRequest{Direction: fc.StepDirectionIncrease}); err == nil {
		t.Error("failed Step answered SUCCESS")
	}
}

// Report: the setting seen at the fan, without the Output; ReportCurrent moves only the currents.
func TestReport(t *testing.T) {
	f := newFixture(t, cfgMultiSpeed, nil)
	f.env.Post = func(fn func()) { fn() }
	f.outs = nil
	if err := f.s.Report(70); err != nil {
		t.Fatal(err)
	}
	f.expect(attrFanMode, int(fc.FanModeHigh))
	f.expect(attrPercent, 70)
	f.expect(attrSpeed, 7)
	f.expect(attrPercentCur, 70)
	f.expect(attrSpeedCur, 7)
	if err := f.s.ReportCurrent(65); err != nil {
		t.Fatal(err)
	}
	f.expect(attrPercentCur, 65)
	f.expect(attrSpeedCur, 7)
	f.expect(attrPercent, 70)
	if err := f.s.Report(0); err != nil {
		t.Fatal(err)
	}
	f.expect(attrFanMode, int(fc.FanModeOff))
	f.expect(attrPercentCur, 0)
	if len(f.outs) != 0 {
		t.Errorf("Report drove the output: %+v", f.outs)
	}
	if err := f.s.Report(101); err == nil {
		t.Error("Report(101) accepted")
	}
}

// A bridged fan drives nothing at creation and keeps its stored mode until Report.
func TestBridgedStart(t *testing.T) {
	st := storeFanMode(t, fc.FanModeLow)
	env, _, _ := et.Env(st)
	env.Bridged = true
	var outs []Setting
	s := New(env, Config{Sequence: fc.FanModeSequenceOffLowHigh, Output: func(v Setting) error { outs = append(outs, v); return nil }})
	if len(outs) != 0 || s.FanMode() != fc.FanModeLow {
		t.Errorf("outputs %+v, mode %d", outs, s.FanMode())
	}
}

// FanMode and PercentSetting are persisted; a stored percent that matches the mode is kept.
func TestPersistence(t *testing.T) {
	st := storage.NewMemory()
	f := newFixture(t, cfgOffLowMedHi, st)
	f.mustWrite(attrPercent, 45)
	g := newFixture(t, cfgOffLowMedHi, st)
	g.expect(attrFanMode, int(fc.FanModeMedium))
	g.expect(attrPercent, 45)
}

func TestReadUnsupported(t *testing.T) {
	f := newFixture(t, cfgOffLowHigh, nil)
	w := tlv.NewWriter()
	if err := f.s.Read(et.Ctx(), attrSpeed, w, tlv.Anonymous()); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("SpeedSetting without MultiSpeed: %v", err)
	}
	if err := f.write(uint32(fc.AttributeFanModeSequence), 0); !errors.Is(err, im.UnsupportedWrite) {
		t.Errorf("write FanModeSequence: %v", err)
	}
}

// PercentSetting to FanMode, CHIP ComputeFanModeFromPercent (FanControlCluster.cpp).
func TestPercentToMode(t *testing.T) {
	for _, c := range []struct {
		cfg  Config
		p    uint64
		want fc.FanModeEnum
	}{
		{cfgOffLowMedHi, 33, fc.FanModeLow}, {cfgOffLowMedHi, 34, fc.FanModeMedium},
		{cfgOffLowMedHi, 66, fc.FanModeMedium}, {cfgOffLowMedHi, 67, fc.FanModeHigh},
		{cfgOffLowHigh, 50, fc.FanModeLow}, {cfgOffLowHigh, 51, fc.FanModeHigh},
		{cfgOffHigh, 1, fc.FanModeHigh}, {cfgOffHighAuto, 1, fc.FanModeHigh},
	} {
		f := newFixture(t, c.cfg, nil)
		f.mustWrite(attrPercent, c.p)
		if got := f.read(attrFanMode); got != int(c.want) {
			t.Errorf("sequence %d, %d %%: mode %d, want %d", c.cfg.Sequence, c.p, got, c.want)
		}
	}
}

func some(v uint8) dm.Nullable[uint8] { return dm.NonNull(v) }

package colorcontrol

// Cases beyond the CHIP unit tests: the requirements of CONFORMANCE.md that no CHIP test
// covers, the matter.js ColorControlServer and ColorControlScenes cases in scope (read for
// comparison, packages/node/test/behaviors/color-control, nothing copied), and the
// application side (output, Report, revert).

import (
	"errors"
	"slices"
	"testing"

	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

func allCfg() Config {
	return Config{Features: Supported, PhysicalMinMireds: 153, PhysicalMaxMireds: 500,
		Initial: dm.Some(Color{Mode: hsMode, Hue: 10, Saturation: 20})}
}

func (f *fixture) dirty(a cc.AttributeID) bool { return f.rec.Dirty(cc.ID, uint32(a)) }

func (f *fixture) quietOnly(a cc.AttributeID) bool {
	changed := slices.ContainsFunc(f.rec.Changes, func(c endpoint.Change) bool { return c.Attribute == uint32(a) })
	return changed && !f.dirty(a)
}

// 3.2.7 attribute list and 3.2.8 accepted commands of the HS, XY and CT features; the
// EnhancedHue and ColorLoop commands are not accepted.
func TestFeatureComposition(t *testing.T) {
	s := newFixture(t, allCfg(), nil).s
	attrs := et.AttributeIDs(s)
	for _, a := range []cc.AttributeID{cc.AttributeCurrentHue, cc.AttributeCurrentSaturation, cc.AttributeRemainingTime,
		cc.AttributeCurrentX, cc.AttributeCurrentY, cc.AttributeColorTemperatureMireds, cc.AttributeColorMode, cc.AttributeOptions,
		cc.AttributeNumberOfPrimaries, cc.AttributeEnhancedColorMode, cc.AttributeColorCapabilities,
		cc.AttributeColorTempPhysicalMinMireds, cc.AttributeColorTempPhysicalMaxMireds,
		cc.AttributeCoupleColorTempToLevelMinMireds, cc.AttributeStartUpColorTemperatureMireds} {
		if !slices.Contains(attrs, uint32(a)) {
			t.Errorf("attribute %#x missing", a)
		}
	}
	if slices.Contains(attrs, uint32(cc.AttributeEnhancedCurrentHue)) || slices.Contains(attrs, uint32(cc.AttributeColorLoopActive)) {
		t.Error("EHUE/CL attribute listed")
	}
	cmds := et.CommandIDs(s)
	if len(cmds) != 14 || slices.Contains(cmds, uint32(cc.CommandEnhancedMoveToHue)) || slices.Contains(cmds, uint32(cc.CommandColorLoopSet)) {
		t.Errorf("commands %v", cmds)
	}
	if _, err := et.Invoke(s, uint32(cc.CommandEnhancedMoveToHue), &cc.EnhancedMoveToHueRequest{}); st(err) != im.UnsupportedCommand {
		t.Errorf("EnhancedMoveToHue: %v", err)
	}
	if v, ok, _ := et.ReadUint(s, uint32(cc.AttributeNumberOfPrimaries)); ok {
		t.Errorf("NumberOfPrimaries %d, want null", v)
	}
	for _, a := range []cc.AttributeID{cc.AttributeCurrentHue, cc.AttributeColorMode, cc.AttributeColorTempPhysicalMinMireds} {
		if st(et.WriteUint(s, uint32(a), 1)) != im.UnsupportedWrite {
			t.Errorf("%#x writable", a)
		}
	}
}

// CoupleColorTempToLevelMinMireds is within the physical range (3.2.7.22; TC_CC_2_1 step 22).
func TestCoupleMinMiredsInPhysicalRange(t *testing.T) {
	for _, c := range []struct{ in, want uint16 }{{0, 153}, {100, 153}, {300, 300}, {600, 500}} {
		cfg := allCfg()
		cfg.CoupleMinMireds = c.in
		if v, _, _ := et.ReadUint(newFixture(t, cfg, nil).s, uint32(cc.AttributeCoupleColorTempToLevelMinMireds)); v != uint64(c.want) {
			t.Errorf("%d: %d", c.in, v)
		}
	}
}

// Attributes of another mode read as the current color converted (3.2.8.2).
func TestReadConvertsOtherModes(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToColorTemperature(154, 0, none, none) // 6500 K, near white
	x, _, _ := et.ReadUint(f.s, uint32(cc.AttributeCurrentX))
	sat, _, _ := et.ReadUint(f.s, uint32(cc.AttributeCurrentSaturation))
	m, _, _ := et.ReadUint(f.s, uint32(cc.AttributeColorTemperatureMireds))
	if !near16(uint16(x), 20545, 200) || sat > 10 || m != 154 {
		t.Fatal(x, sat, m)
	}
	if mode, _, _ := et.ReadUint(f.s, uint32(cc.AttributeEnhancedColorMode)); mode != uint64(ctMode) {
		t.Fatal(mode)
	}
}

// A command switching the mode starts from the current color converted, and the mode
// attributes are reported (3.2.8.2, 3.2.7.10; matter.js "converts the xy color to hue where a hue
// and saturation scene switches from xy mode").
func TestModeSwitchStartsFromConvertedColor(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(0, 254, 0, none, none) // red
	f.rec.Clear()
	_ = f.s.MoveToColor(20493, 21561, 100, none, none) // to white over 10 s
	if f.s.Mode() != xyMode || !f.dirty(cc.AttributeColorMode) || !f.dirty(cc.AttributeEnhancedColorMode) {
		t.Fatal("mode not reported")
	}
	if c := f.s.Color(); !near16(c.X, 41943, 400) || !near16(c.Y, 21627, 400) { // starts at red
		t.Fatalf("start %+v", c)
	}
	f.complete()
	if c := f.s.Color(); c.X != 20493 || c.Y != 21561 {
		t.Fatal(c)
	}
}

// Quieter reporting (the Q quality of 3.2.7.2 to 3.2.7.9): steps are quiet,
// the end of the movement is reported, the output gets every step.
func TestTransitionReporting(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	f.out = nil
	f.rec.Clear()
	_ = f.s.MoveToSaturation(200, 20, none, none) // 2 s
	f.advance(1000)
	if !f.quietOnly(cc.AttributeCurrentSaturation) || len(f.out) == 0 {
		t.Fatal("mid-transition", f.rec.Changes, len(f.out))
	}
	f.advance(1000)
	if !f.dirty(cc.AttributeCurrentSaturation) || f.out[len(f.out)-1].Saturation != 200 || f.s.TransitionActive() {
		t.Fatal("end", f.s.Color())
	}
	if !f.dirty(cc.AttributeRemainingTime) || f.remaining() != 0 {
		t.Fatal("RemainingTime end")
	}
}

// A command while a movement runs starts from where it is, and the values of the replaced
// movement are reported (matter.js "reports both new values before the end where
// MoveToHueAndSaturation replaces their transitions").
func TestCommandDuringTransition(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(110, 220, 100, none, none) // 10 s
	f.advance(5000)
	mid := f.s.Color()
	if mid.Hue != 60 || mid.Saturation != 120 {
		t.Fatal(mid)
	}
	f.rec.Clear()
	_ = f.s.MoveToHueAndSaturation(10, 20, 50, none, none)
	if !f.dirty(cc.AttributeCurrentHue) || !f.dirty(cc.AttributeCurrentSaturation) {
		t.Fatal("replaced values not reported")
	}
	f.advance(2500)
	if c := f.s.Color(); c.Hue != 35 || c.Saturation != 70 {
		t.Fatal(c)
	}
	f.complete()
	if c := f.s.Color(); c.Hue != 10 || c.Saturation != 20 {
		t.Fatal(c)
	}
}

// Stop in the middle reports and stores where it stopped (quieter reporting: the end of the
// movement); CHIP freezes the values without reporting them.
func TestStopMidTransition(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToColorTemperature(500, 100, none, none)
	f.advance(3000)
	f.rec.Clear()
	_ = f.s.StopMoveStep(none, none)
	frozen := f.s.Color().Mireds
	if !f.dirty(cc.AttributeColorTemperatureMireds) || !f.dirty(cc.AttributeRemainingTime) || f.s.TransitionActive() {
		t.Fatal("stop not reported")
	}
	f.complete()
	if f.s.Color().Mireds != frozen {
		t.Fatal(f.s.Color())
	}
	f.rec.Clear()
	_ = f.s.StopMoveStep(none, none) // idle: nothing reported (matter.js "reports nothing ... while idle")
	if len(f.rec.Changes) != 0 {
		t.Fatal(f.rec.Changes)
	}
}

// A target equal to the current color changes nothing: no output, no report.
func TestTargetEqualsCurrent(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	f.out = nil
	f.rec.Clear()
	_ = f.s.MoveToHueAndSaturation(10, 20, 0, none, none)
	_ = f.s.MoveToHueAndSaturation(10, 20, 30, none, none)
	f.complete()
	if len(f.out) != 0 || f.dirty(cc.AttributeCurrentHue) || f.dirty(cc.AttributeCurrentSaturation) {
		t.Fatal(f.out, f.rec.Changes)
	}
}

// ExecuteIfOff (3.2.8.3): the Options attribute lets a command run while off; the
// command's mask and override win over it.
func TestExecuteIfOffOptions(t *testing.T) {
	oo := &onOff{}
	cfg := allCfg()
	cfg.OnOff = oo
	f := newFixture(t, cfg, nil)
	eio := cc.OptionsExecuteIfOff
	_ = f.s.MoveToHue(50, cc.DirectionShortest, 0, none, none)
	if f.s.Color().Hue != 10 {
		t.Fatal("ran while off")
	}
	_ = et.WriteUint(f.s, uint32(cc.AttributeOptions), uint64(eio))
	_ = f.s.MoveToHue(50, cc.DirectionShortest, 0, none, none)
	if f.s.Color().Hue != 50 {
		t.Fatal("Options.ExecuteIfOff ignored")
	}
	_ = f.s.MoveToHue(60, cc.DirectionShortest, 0, eio, none) // the mask clears it for this command
	if f.s.Color().Hue != 50 {
		t.Fatal("override ignored")
	}
	if st(f.s.StopMoveStep(eio, none)) != im.Success {
		t.Fatal("stop")
	}
}

// matter.js "keeps moving hue while saturation commands arrive faster than the step interval".
func TestHueMovesWhileSaturationCommandsArrive(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveHue(cc.MoveModeUp, 10, none, none)
	for i := 0; i < 10; i++ {
		_ = f.s.MoveToSaturation(uint8(30+i), 0, none, none)
		f.advance(50)
	}
	if h := f.s.Color().Hue; h != 15 { // 10 + 10/s * 0.5 s
		t.Fatal(h)
	}
}

// matter.js "holds y on MoveColor with a rate for x only while a previous MoveColor moves y"
// and "holds x on StepColor with a step for y only while a previous StepColor moves x".
func TestXYAxisWithoutRateHolds(t *testing.T) {
	f := newFixture(t, xyCfg(), nil)
	_ = f.s.MoveColor(0, 1000, none, none)
	f.advance(1000)
	y := f.s.Color().Y
	_ = f.s.MoveColor(1000, 0, none, none)
	f.advance(1000)
	if c := f.s.Color(); c.Y != y || c.X != 2000 {
		t.Fatal(c, y)
	}
	g := newFixture(t, xyCfg(), nil)
	_ = g.s.StepColor(1000, 0, 100, none, none)
	g.advance(5000)
	x := g.s.Color().X
	_ = g.s.StepColor(0, 1000, 10, none, none)
	g.complete()
	if c := g.s.Color(); c.X != x || c.Y != 3000 {
		t.Fatal(c, x)
	}
}

// matter.js "cropped targets": a step beyond a limit takes the whole transition time to it.
// A CT step Up from above the command maximum stays (matter.js moves it down to the maximum;
// here a step never goes against its direction).
func TestCroppedTargets(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.StepSaturation(cc.StepModeUp, 250, 100, none, none) // 20 -> 254 over 10 s
	f.advance(5000)
	if s := f.s.Color().Saturation; s != 137 {
		t.Fatal(s)
	}
	g := newFixture(t, allCfg(), nil)
	_ = g.s.MoveToColorTemperature(400, 0, none, none)
	_ = g.s.StepColorTemperature(cc.StepModeUp, 10, 10, 0, 300, none, none)
	g.complete()
	if m := g.s.Color().Mireds; m != 400 {
		t.Fatal(m)
	}
}

// CT move and step fields outside the physical range (153..500): both bounds are clamped into
// it, and a move or step never goes against its direction (CHIP lets Step Down from 300 with
// a minimum of 600 end at 600, Move Up with a maximum of 100 at 100).
func TestCTFieldsOutsidePhysicalRange(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	for _, c := range []struct {
		name string
		do   func() error
		want uint16
	}{
		{"step down, min 600", func() error { return f.s.StepColorTemperature(cc.StepModeDown, 10, 0, 600, 0, none, none) }, 300},
		{"move up, max 100", func() error { return f.s.MoveColorTemperature(cc.MoveModeUp, 50, 0, 100, none, none) }, 300},
		{"step up, max 100", func() error { return f.s.StepColorTemperature(cc.StepModeUp, 10, 0, 0, 100, none, none) }, 300},
		{"move down, min 600", func() error { return f.s.MoveColorTemperature(cc.MoveModeDown, 50, 600, 0, none, none) }, 300},
		{"step up, max 600", func() error { return f.s.StepColorTemperature(cc.StepModeUp, 400, 0, 0, 600, none, none) }, 500},
		{"move down, min 100", func() error { return f.s.MoveColorTemperature(cc.MoveModeDown, 1000, 100, 0, none, none) }, 153},
	} {
		_ = f.s.MoveToColorTemperature(300, 0, none, none)
		if err := c.do(); err != nil {
			t.Fatal(c.name, err)
		}
		f.complete()
		if m := f.s.Color().Mireds; m != c.want {
			t.Errorf("%s: %d mireds, want %d", c.name, m, c.want)
		}
	}
}

// A report of an earlier color is a real change once the output took the newer one (a wall
// button back to the first color); only colors still on their way are echoes.
func TestReportBackToEarlierColor(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(0, 254, 0, none, none)
	_ = f.s.MoveToHueAndSaturation(170, 254, 0, none, none)
	if err := f.s.ReportHueSat(0, 254); err != nil {
		t.Fatal(err)
	}
	if c := f.s.Color(); c.Hue != 0 {
		t.Fatalf("report back to hue 0 ignored: %+v", c)
	}
}

// A small real change in the same mode is not taken for an echo (RGB tolerance only for colors
// still on their way, or a report in another mode).
func TestReportSmallChange(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToColorTemperature(405, 0, none, none)
	_ = f.s.ReportColorTemperature(410)
	if m := f.s.Color().Mireds; m != 410 {
		t.Fatalf("410 ignored: %d", m)
	}
	_ = f.s.MoveToHueAndSaturation(100, 200, 0, none, none)
	_ = f.s.ReportHueSat(101, 200)
	if h := f.s.Color().Hue; h != 101 {
		t.Fatalf("hue 101 ignored: %d", h)
	}
	if err := f.s.ReportXY(HSToXY(101, 200)); err != nil || f.s.Mode() != hsMode { // the same color in XY: echo
		t.Fatalf("cross-mode echo switched the mode: %+v", f.s.Color())
	}
}

// A command switching the mode hands the color in the new mode to the output even when the
// color itself does not change at the start of the transition.
func TestModeSwitchReachesOutput(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	f.out = nil
	_ = f.s.MoveToColorTemperature(400, 100, none, none)
	if len(f.out) != 1 || f.out[0].Mode != ctMode {
		t.Fatalf("outputs %+v", f.out)
	}
}

// A failing output at the start of a transition into another mode puts back the last color
// and mode the output took, and the transition stops.
func TestRevertAcrossModesDuringTransition(t *testing.T) {
	var err error
	cfg := allCfg()
	cfg.Output = func(Color) error { return err }
	f := newFixture(t, cfg, nil)
	_ = f.s.MoveToColor(30000, 20000, 0, none, none)
	err = errors.New("CLU offline")
	_ = f.s.MoveToColorTemperature(400, 100, none, none)
	f.advance(1000)
	if f.s.TransitionActive() || f.s.Color() != (Color{Mode: xyMode, X: 30000, Y: 20000}) {
		t.Fatalf("%+v", f.s.Color())
	}
	err = nil
	_ = f.s.MoveToColorTemperature(400, 100, none, none)
	f.advance(3000)
	mid := f.s.Color()
	err = errors.New("CLU offline")
	f.advance(100)
	if f.s.TransitionActive() || f.s.Mode() != ctMode || f.s.Color().Mireds > mid.Mireds || f.s.Color().Mireds == 0 {
		t.Fatalf("mid-transition failure: %+v (was %+v)", f.s.Color(), mid)
	}
}

// matter.js "keeps the color temperature moving on MoveHue with MoveMode Stop" and
// "keeps hue and saturation moving on MoveColorTemperature with MoveMode Stop".
func TestStopsOfOtherAxesLeaveMovementAlone(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToColorTemperature(500, 100, none, none)
	f.advance(1000)
	_ = f.s.MoveHue(cc.MoveModeStop, 0, none, none)
	f.complete()
	if f.s.Color().Mireds != 500 {
		t.Fatal(f.s.Color())
	}
	_ = f.s.MoveToHueAndSaturation(100, 100, 100, none, none)
	f.advance(1000)
	_ = f.s.MoveColorTemperature(cc.MoveModeStop, 0, 0, 0, none, none)
	f.complete()
	if c := f.s.Color(); c.Hue != 100 || c.Saturation != 100 {
		t.Fatal(c)
	}
}

// The output gets the color the command set; a failed output answers FAILURE and puts the
// last color the output took back (docs/notes/app-api.md, Command results).
func TestOutputFailureReverts(t *testing.T) {
	fail := errors.New("CLU offline")
	var err error
	cfg := allCfg()
	cfg.Output = func(Color) error { return err }
	f := newFixture(t, cfg, nil)
	err = fail
	f.rec.Clear()
	_, got := et.Invoke(f.s, uint32(cc.CommandMoveToHueAndSaturation), &cc.MoveToHueAndSaturationRequest{Hue: 100, Saturation: 200})
	if got == nil || f.s.Color() != (Color{Mode: hsMode, Hue: 10, Saturation: 20}) || !f.dirty(cc.AttributeCurrentHue) {
		t.Fatal(got, f.s.Color())
	}
	err = nil
	if _, got = et.Invoke(f.s, uint32(cc.CommandMoveToColor), &cc.MoveToColorRequest{ColorX: 30000, ColorY: 20000}); got != nil {
		t.Fatal(got)
	}
	err = fail
	_, got = et.Invoke(f.s, uint32(cc.CommandMoveToColorTemperature), &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 300})
	if got == nil || f.s.Color() != (Color{Mode: xyMode, X: 30000, Y: 20000}) || f.s.Mode() != xyMode {
		t.Fatal("not reverted across modes", f.s.Color())
	}
}

// A failing step of a transition stops it at the last color the output took.
func TestOutputFailureStopsTransition(t *testing.T) {
	var err error
	cfg := allCfg()
	cfg.Output = func(Color) error { return err }
	f := newFixture(t, cfg, nil)
	_ = f.s.MoveToSaturation(200, 100, none, none)
	f.advance(2000)
	ok := f.s.Color()
	err = errors.New("CLU offline")
	f.advance(100)
	if f.s.TransitionActive() || f.s.Color() != ok {
		t.Fatal(f.s.Color(), ok)
	}
}

// Report sets the color without the output and stops a movement; the echo of a sent color
// (also converted, within 2 in each RGB channel) changes nothing.
func TestReport(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(100, 200, 0, none, none)
	n := len(f.out)
	f.rec.Clear()
	r, g, b := HSToRGB(100, 200)
	h, s, _ := FromRGB(r, g, b) // what vclu reads back from an RGB module
	if err := f.s.ReportHueSat(h, s); err != nil {
		t.Fatal(err)
	}
	if len(f.rec.Changes) != 0 || f.s.Color().Hue != 100 {
		t.Fatal("echo changed", f.rec.Changes)
	}
	_ = f.s.MoveToSaturation(254, 100, none, none)
	f.advance(1000)
	_ = f.s.ReportColorTemperature(9999) // a wall panel set warm white
	if f.s.TransitionActive() || f.s.Color() != (Color{Mode: ctMode, Mireds: 500}) || len(f.out) <= n {
		t.Fatal(f.s.Color())
	}
	if !f.dirty(cc.AttributeColorTemperatureMireds) || !f.dirty(cc.AttributeColorMode) {
		t.Fatal("report not reported")
	}
	sent := len(f.out)
	_ = f.s.ReportXY(30000, 30000)
	if len(f.out) != sent || f.s.Color() != (Color{Mode: xyMode, X: 30000, Y: 30000}) {
		t.Fatal("report drove the output", f.s.Color())
	}
}

// A bridged color light drives nothing at creation and does not apply
// StartUpColorTemperatureMireds; the stored color shows until Report.
func TestBridgedStart(t *testing.T) {
	cfg := allCfg()
	cfg.StartUpMireds = dm.NonNull[uint16](300)
	f := newFixture(t, cfg, nil)
	if len(f.out) != 1 || f.s.Mode() != ctMode {
		t.Fatal("native start", f.out)
	}
	_ = f.s.MoveToHueAndSaturation(40, 50, 0, none, none)
	f.s.Stop()
	env, _, _ := et.Env(f.store)
	env.Bridged = true
	var out []Color
	cfg.Output = func(c Color) error { out = append(out, c); return nil }
	s := New(env, cfg)
	if len(out) != 0 || s.Color() != (Color{Mode: hsMode, Hue: 40, Saturation: 50}) {
		t.Fatal(out, s.Color())
	}
}

// Steps are not stored, the end is (CHIP: settle-triggered writes).
func TestTransitionStepsNotStored(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveToHueAndSaturation(10, 20, 0, none, none) // settles: stored
	_ = f.s.MoveToSaturation(200, 100, none, none)
	f.advance(5000)
	if v, _ := f.store.Get(f.s.Key(uint32(cc.AttributeCurrentSaturation))); len(v) != 1 || v[0] != 20 {
		t.Fatal(v)
	}
	f.complete()
	if v, _ := f.store.Get(f.s.Key(uint32(cc.AttributeCurrentSaturation))); len(v) != 1 || v[0] != 200 {
		t.Fatal(v)
	}
}

// Every scene round-trips: what SceneSave stores, SceneValidate accepts and SceneApply
// restores, in each mode (matter.js scene recall).
func TestSceneRoundTrip(t *testing.T) {
	for _, c := range []Color{{Mode: hsMode, Hue: 30, Saturation: 40}, {Mode: xyMode, X: 30000, Y: 20000}, {Mode: ctMode, Mireds: 370}} {
		f := newFixture(t, allCfg(), nil)
		_ = f.s.Report(c)
		pairs := f.s.SceneSave()
		if err := f.s.SceneValidate(pairs); err != nil {
			t.Fatal(c, err)
		}
		_ = f.s.MoveToHueAndSaturation(200, 200, 0, none, none)
		if err := f.s.SceneApply(pairs, 0); err != nil {
			t.Fatal(err)
		}
		if f.s.Color() != c {
			t.Fatal(c, f.s.Color())
		}
	}
}

// matter.js "stops a running hue move where a scene in the same color mode is recalled".
func TestSceneStopsHueMove(t *testing.T) {
	f := newFixture(t, allCfg(), nil)
	_ = f.s.MoveHue(cc.MoveModeUp, 50, none, none)
	f.advance(1000)
	_ = f.s.SceneApply([]sm.AttributeValuePairStruct{pair8(cc.AttributeCurrentHue, 5), pair8(cc.AttributeCurrentSaturation, 6),
		pair8(cc.AttributeEnhancedColorMode, uint8(hsMode))}, 0)
	f.advance(5000)
	if c := f.s.Color(); c.Hue != 5 || c.Saturation != 6 || f.s.TransitionActive() {
		t.Fatal(c)
	}
}

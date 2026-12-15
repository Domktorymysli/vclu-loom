package levelcontrol

// Ports of connectedhomeip src/app/clusters/level-control/tests/TestLevelControlBase.cpp,
// TestLevelControlLighting.cpp, TestLevelControlOnOff.cpp and TestLevelControlScenes.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests). Each test
// names the CHIP test and line. CHIP's single TimerDelegateMock slot is our TransitionActive;
// its OnOffCluster is behaviors/onoff without Lighting.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/onoff"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

const eif = lc.OptionsExecuteIfOff

type fixture struct {
	t     *testing.T
	s     *Server
	oo    *onoff.Server
	env   *endpoint.Env
	clk   interface{ Advance(time.Duration) }
	rec   *et.Recorder
	level uint8 // last output
	calls int
}

// newFixture builds a server; withOnOff adds an On/Off server, ooFeature sets the OO bit.
func newFixture(t *testing.T, cfg Config, withOnOff, ooFeature bool, store storage.Store) *fixture {
	t.Helper()
	env, clk, rec := et.Env(store)
	f := &fixture{t: t, env: env, clk: clk, rec: rec}
	if withOnOff {
		f.oo = onoff.New(env, onoff.Config{})
		cfg.OnOff, cfg.OnOffFeature = f.oo, ooFeature
	}
	cfg.Output = func(l uint8) error { f.level, f.calls = l, f.calls+1; return nil }
	f.s = New(env, cfg)
	return f
}

func base(t *testing.T, cfg Config) *fixture { return newFixture(t, cfg, false, false, nil) }
func coupled(t *testing.T, cfg Config) *fixture {
	return newFixture(t, cfg, true, true, nil)
}

func (f *fixture) init(level uint8) {
	f.t.Helper()
	if err := f.s.MoveToLevel(level, dm.NonNull[uint16](0), eif, eif); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) invoke(cmd lc.CommandID, req im.Encoder) error {
	f.t.Helper()
	_, err := et.Invoke(f.s, uint32(cmd), req)
	return err
}

func (f *fixture) mustInvoke(cmd lc.CommandID, req im.Encoder) {
	f.t.Helper()
	if err := f.invoke(cmd, req); err != nil {
		f.t.Fatalf("invoke %d: %v", cmd, err)
	}
}

func (f *fixture) read(a lc.AttributeID) (uint64, bool) {
	f.t.Helper()
	v, set, err := et.ReadUint(f.s, uint32(a))
	if err != nil {
		f.t.Fatalf("read %d: %v", a, err)
	}
	return v, set
}

func (f *fixture) levelIs(want uint8) bool {
	v, set := f.read(lc.AttributeCurrentLevel)
	return set && v == uint64(want)
}

func (f *fixture) advance(d time.Duration, n int) {
	for range n {
		f.clk.Advance(d)
	}
}

// finish advances by d until no transition runs (bounded).
func (f *fixture) finish(d time.Duration) {
	for i := 0; f.s.TransitionActive() && i < 1000; i++ {
		f.clk.Advance(d)
	}
}

func mtl(level uint8, tt dm.Nullable[uint16], mask, override lc.OptionsBitmap) *lc.MoveToLevelRequest {
	return &lc.MoveToLevelRequest{Level: level, TransitionTime: tt, OptionsMask: mask, OptionsOverride: override}
}

func ds(v uint16) dm.Nullable[uint16] { return dm.NonNull(v) }

func ids[T ~uint32](v ...T) []uint32 {
	out := make([]uint32, len(v))
	for i, x := range v {
		out[i] = uint32(x)
	}
	return out
}

// TestLevelControlBase.cpp:39 TestAcceptedCommands, :139 TestAttributes, :59 TestReadAttributes.
func TestCHIPBaseMetadata(t *testing.T) {
	f := base(t, Config{})
	want := ids(lc.CommandMoveToLevel, lc.CommandMove, lc.CommandStep, lc.CommandStop, lc.CommandMoveToLevelWithOnOff,
		lc.CommandMoveWithOnOff, lc.CommandStepWithOnOff, lc.CommandStopWithOnOff)
	if got := et.CommandIDs(f.s); !et.SameSet(got, want) {
		t.Errorf("commands %v", got)
	}
	if got := et.AttributeIDs(f.s); !et.SameSet(got, ids(lc.AttributeCurrentLevel, lc.AttributeOptions, lc.AttributeOnLevel)) {
		t.Errorf("attributes %v", got)
	}
	if f.s.Info().Revision != lc.Revision {
		t.Error("revision")
	}
	if _, set := f.read(lc.AttributeCurrentLevel); set {
		t.Error("CurrentLevel not null")
	}
}

// TestLevelControlBase.cpp:76 TestWriteOptions, :154 TestDelegateCallbacks (as a reported change).
func TestCHIPWriteOptions(t *testing.T) {
	f := base(t, Config{})
	f.rec.Clear()
	if err := et.WriteUint(f.s, uint32(lc.AttributeOptions), uint64(eif)); err != nil || f.s.Options() != eif {
		t.Fatalf("%v %v", err, f.s.Options())
	}
	if !f.rec.Dirty(lc.ID, uint32(lc.AttributeOptions)) {
		t.Error("Options change not reported")
	}
}

// TestLevelControlBase.cpp:88 TestReadMinMaxLevel, :113 TestDefaultMoveRate, :130 _Zero, :303 TestGetters.
func TestCHIPOptionalAttributes(t *testing.T) {
	if _, _, err := et.ReadUint(base(t, Config{}).s, uint32(lc.AttributeMinLevel)); err == nil {
		t.Error("MinLevel read without the attribute")
	}
	f := base(t, Config{MinLevel: dm.Some[uint8](10), MaxLevel: dm.Some[uint8](200),
		DefaultMoveRate: dm.Some(dm.NonNull[uint8](50)), OnTransitionTime: dm.Some(ds(100)),
		OffTransitionTime: dm.Some(ds(200)), OnOffTransitionTime: dm.Some[uint16](300)})
	if v, _ := f.read(lc.AttributeMinLevel); v != 10 {
		t.Errorf("MinLevel %d", v)
	}
	if v, _ := f.read(lc.AttributeDefaultMoveRate); v != 50 {
		t.Errorf("DefaultMoveRate %d", v)
	}
	if f.s.MinLevel() != 10 || f.s.MaxLevel() != 200 || f.s.RemainingTime() != 0 {
		t.Error("getters")
	}
	for a, want := range map[lc.AttributeID]uint64{lc.AttributeOnTransitionTime: 100, lc.AttributeOffTransitionTime: 200, lc.AttributeOnOffTransitionTime: 300} {
		if v, _ := f.read(a); v != want {
			t.Errorf("attribute %d: %d", a, v)
		}
	}
	if err := et.WriteUint(f.s, uint32(lc.AttributeDefaultMoveRate), 0); !errors.Is(err, im.ConstraintError) {
		t.Errorf("DefaultMoveRate 0: %v", err)
	}
}

// TestLevelControlBase.cpp:168 ClipsAboveMaxLevel, :191 ClipsBelowMinLevel, :218 RejectsBeyondFieldConstraint.
func TestCHIPMoveToLevelBounds(t *testing.T) {
	f := base(t, Config{MinLevel: dm.Some[uint8](1), MaxLevel: dm.Some[uint8](200)})
	f.init(10)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(201, ds(0), 0, 0))
	if !f.levelIs(200) {
		t.Error("201 not clipped to 200")
	}
	f.mustInvoke(lc.CommandMoveToLevel, mtl(0, ds(0), 0, 0))
	if !f.levelIs(1) {
		t.Error("0 not clipped to 1")
	}
	if err := base(t, Config{}).invoke(lc.CommandMoveToLevel, mtl(255, ds(0), 0, 0)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("255: %v", err)
	}
}

// TestLevelControlBase.cpp:233 TestMoveRateZero, :248 TestStepSizeZero.
func TestCHIPInvalidCommands(t *testing.T) {
	f := base(t, Config{})
	if err := f.invoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](0)}); !errors.Is(err, im.InvalidCommand) {
		t.Errorf("rate 0: %v", err)
	}
	if err := f.invoke(lc.CommandStep, &lc.StepRequest{StepMode: lc.StepModeUp, StepSize: 0, TransitionTime: ds(0)}); !errors.Is(err, im.InvalidCommand) {
		t.Errorf("step 0: %v", err)
	}
}

// TestLevelControlBase.cpp:273 TestImmediateExecution, :338 TestStateGetters.
func TestCHIPImmediate(t *testing.T) {
	f := base(t, Config{})
	f.init(0)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(100, ds(0), 0, 0))
	if !f.levelIs(100) || f.level != 100 || f.s.TransitionActive() {
		t.Error("immediate move")
	}
	f.s.SetOptions(eif)
	if v, _ := f.s.CurrentLevel().Get(); v != 100 || f.s.Options() != eif {
		t.Error("state getters")
	}
}

// TestLevelControlBase.cpp:324 TestFeatureMap; TestLevelControlLighting.cpp:71 TestLightingEnforcesConstraints.
func TestCHIPFeatureMap(t *testing.T) {
	f := newFixture(t, Config{Lighting: true}, true, true, nil)
	fm := f.s.Info().FeatureMap
	if fm&uint32(lc.FeatureOnOff) == 0 || fm&uint32(lc.FeatureLighting) == 0 || f.s.MinLevel() != 1 || f.s.MaxLevel() != 254 {
		t.Errorf("FeatureMap %b min %d max %d", fm, f.s.MinLevel(), f.s.MaxLevel())
	}
}

// TestLevelControlBase.cpp:359 TestMoveToLevelCommand, :388 _NullCurrentLevel, :413 TestTimerFired, :453 TestStopCommand.
func TestCHIPTransitions(t *testing.T) {
	f := base(t, Config{})
	f.init(0)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(100, ds(100), 0, 0))
	if !f.s.TransitionActive() || !f.levelIs(0) {
		t.Error("transition not started")
	}
	f.mustInvoke(lc.CommandStop, &lc.StopRequest{})
	if f.s.TransitionActive() {
		t.Error("Stop kept the transition")
	}

	g := base(t, Config{})
	g.mustInvoke(lc.CommandMoveToLevel, mtl(100, ds(10), 0, 0))
	if !g.levelIs(100) {
		t.Error("from null: not immediate")
	}

	h := base(t, Config{})
	h.init(0)
	h.mustInvoke(lc.CommandMoveToLevel, mtl(2, ds(20), 0, 0))
	h.clk.Advance(time.Second)
	if !h.levelIs(1) || !h.s.TransitionActive() {
		t.Error("after 1 s")
	}
	h.clk.Advance(time.Second)
	if !h.levelIs(2) || h.s.TransitionActive() {
		t.Error("after 2 s")
	}
}

// TestLevelControlBase.cpp:483 TestMoveToLevelFallback (null TransitionTime uses OnOffTransitionTime).
func TestCHIPMoveToLevelFallback(t *testing.T) {
	f := base(t, Config{OnOffTransitionTime: dm.Some[uint16](0)})
	f.init(0)
	_ = et.WriteUint(f.s, uint32(lc.AttributeOnOffTransitionTime), 100)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(100, dm.Null[uint16](), 0, 0))
	if !f.s.TransitionActive() {
		t.Error("OnOffTransitionTime 100 not used")
	}
	f.mustInvoke(lc.CommandStop, &lc.StopRequest{})
	_ = et.WriteUint(f.s, uint32(lc.AttributeOnOffTransitionTime), 0)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(50, dm.Null[uint16](), 0, 0))
	if f.s.TransitionActive() || !f.levelIs(50) {
		t.Error("OnOffTransitionTime 0 not immediate")
	}
}

// TestLevelControlBase.cpp:528 TestMoveCommand, :571 _NullRateMovesImmediately, :600 _UsesDefaultMoveRate.
func TestCHIPMove(t *testing.T) {
	bounds := Config{MinLevel: dm.Some[uint8](0), MaxLevel: dm.Some[uint8](254)}
	f := base(t, bounds)
	f.init(0)
	f.mustInvoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](10)})
	f.advance(100*time.Millisecond, 10)
	if !f.levelIs(10) {
		v, _ := f.s.CurrentLevel().Get()
		t.Errorf("after 1 s at rate 10: %d", v)
	}
	f.mustInvoke(lc.CommandStop, &lc.StopRequest{})
	if f.s.TransitionActive() {
		t.Error("Stop")
	}

	g := base(t, bounds)
	g.init(0)
	g.mustInvoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.Null[uint8]()})
	if g.s.TransitionActive() || !g.levelIs(254) {
		t.Error("null rate without DefaultMoveRate")
	}

	bounds.DefaultMoveRate = dm.Some(dm.NonNull[uint8](10))
	h := base(t, bounds)
	h.init(0)
	h.mustInvoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.Null[uint8]()})
	h.advance(100*time.Millisecond, 10)
	if !h.levelIs(10) {
		t.Error("null rate with DefaultMoveRate 10")
	}
}

// TestLevelControlBase.cpp:636 TestStepCommand.
func TestCHIPStep(t *testing.T) {
	f := base(t, Config{MinLevel: dm.Some[uint8](0), MaxLevel: dm.Some[uint8](254)})
	f.init(0)
	f.mustInvoke(lc.CommandStep, &lc.StepRequest{StepMode: lc.StepModeUp, StepSize: 10, TransitionTime: ds(100)})
	if !f.s.TransitionActive() {
		t.Fatal("no transition")
	}
	f.advance(time.Second, 10)
	if !f.levelIs(10) || f.s.TransitionActive() {
		t.Error("after 10 s")
	}
}

// TestLevelControlBase.cpp:673 TestCurrentLevelReporting.
func TestCHIPCurrentLevelReporting(t *testing.T) {
	f := base(t, Config{})
	f.rec.Clear()
	f.init(0)
	if !f.rec.Dirty(lc.ID, uint32(lc.AttributeCurrentLevel)) {
		t.Error("initial set not reported")
	}
	f.mustInvoke(lc.CommandMoveToLevel, mtl(10, ds(50), 0, 0))
	f.rec.Clear()
	f.clk.Advance(500 * time.Millisecond)
	if !f.levelIs(1) || f.rec.Dirty(lc.ID, uint32(lc.AttributeCurrentLevel)) {
		t.Error("0.5 s: level 1, not reported")
	}
	f.rec.Clear()
	f.clk.Advance(500 * time.Millisecond)
	if !f.levelIs(2) || !f.rec.Dirty(lc.ID, uint32(lc.AttributeCurrentLevel)) {
		t.Error("1 s: level 2, reported")
	}
}

// TestLevelControlBase.cpp:741 TestStartUpCurrentLevelPersistence, :767 TestCurrentLevelPersistence.
func TestCHIPPersistence(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{Lighting: true}, false, false, store)
	if err := et.WriteUint(f.s, uint32(lc.AttributeStartUpCurrentLevel), 50); err != nil {
		t.Fatal(err)
	}
	if v, err := store.Get(f.s.Key(uint32(lc.AttributeStartUpCurrentLevel))); err != nil || len(v) != 1 || v[0] != 50 {
		t.Errorf("stored StartUpCurrentLevel %v %v", v, err)
	}
	store = storage.NewMemory()
	g := newFixture(t, Config{InitialLevel: dm.NonNull[uint8](10)}, false, false, store)
	g.mustInvoke(lc.CommandMoveToLevel, mtl(123, ds(0), eif, eif))
	if v, err := store.Get(g.s.Key(uint32(lc.AttributeCurrentLevel))); err != nil || len(v) != 1 || v[0] != 123 {
		t.Errorf("stored CurrentLevel %v %v", v, err)
	}
}

// TestLevelControlBase.cpp:799 TestStopWithNullCurrentLevel, TestLevelControlOnOff.cpp:1007.
func TestCHIPStopNullLevel(t *testing.T) {
	f := base(t, Config{})
	f.mustInvoke(lc.CommandStop, &lc.StopRequest{})
	if _, set := f.read(lc.AttributeCurrentLevel); set {
		t.Error("Stop set a level")
	}
	g := coupled(t, Config{})
	g.oo.SetOnOff(false)
	g.mustInvoke(lc.CommandStopWithOnOff, &lc.StopRequest{})
	if _, set := g.read(lc.AttributeCurrentLevel); set || g.oo.OnOff() {
		t.Error("StopWithOnOff with null level")
	}
}

// TestLevelControlLighting.cpp:36 TestStartUpCurrentLevel, :52 TestInitialLevelValidation, :83, :97.
func TestCHIPLightingStart(t *testing.T) {
	if f := base(t, Config{Lighting: true, StartUpCurrentLevel: dm.NonNull[uint8](50)}); !f.levelIs(50) {
		t.Error("StartUpCurrentLevel 50")
	}
	f := base(t, Config{Lighting: true, InitialLevel: dm.NonNull[uint8](0)})
	if !f.levelIs(1) {
		t.Error("initial 0 not clamped to MinLevel 1")
	}
	want := ids(lc.AttributeCurrentLevel, lc.AttributeOptions, lc.AttributeOnLevel, lc.AttributeMinLevel, lc.AttributeMaxLevel,
		lc.AttributeStartUpCurrentLevel, lc.AttributeRemainingTime)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, want) {
		t.Errorf("attributes %v", got)
	}
	if v, _ := f.read(lc.AttributeRemainingTime); v != 0 {
		t.Error("RemainingTime")
	}
}

// TestLevelControlLighting.cpp:109 TestRemainingTime.
func TestCHIPRemainingTime(t *testing.T) {
	f := base(t, Config{Lighting: true})
	f.init(1)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(101, ds(100), 0, 0))
	f.advance(100*time.Millisecond, 10)
	if v, _ := f.read(lc.AttributeRemainingTime); v != 90 {
		t.Errorf("after 1 s: %d", v)
	}
	f.advance(100*time.Millisecond, 50)
	if v, _ := f.read(lc.AttributeRemainingTime); v != 40 {
		t.Errorf("after 6 s: %d", v)
	}
	f.finish(100 * time.Millisecond)
	if v, _ := f.read(lc.AttributeRemainingTime); v != 0 || !f.levelIs(101) {
		t.Errorf("at the end: %d", v)
	}
}

// TestLevelControlLighting.cpp:164 TestRemainingTimeReporting.
func TestCHIPRemainingTimeReporting(t *testing.T) {
	f := base(t, Config{Lighting: true})
	f.init(1)
	rt := uint32(lc.AttributeRemainingTime)
	f.rec.Clear()
	f.mustInvoke(lc.CommandMoveToLevel, mtl(10, ds(5), 0, 0))
	if f.rec.Dirty(lc.ID, rt) {
		t.Error("short transition reported")
	}
	f.finish(100 * time.Millisecond)
	f.rec.Clear()
	f.mustInvoke(lc.CommandMoveToLevel, mtl(100, ds(100), 0, 0))
	if !f.rec.Dirty(lc.ID, rt) {
		t.Error("10 s transition start not reported")
	}
	f.rec.Clear()
	f.advance(100*time.Millisecond, 5)
	f.advance(100*time.Millisecond, 10)
	if f.rec.Dirty(lc.ID, rt) {
		t.Error("countdown reported")
	}
	f.mustInvoke(lc.CommandMoveToLevel, mtl(200, ds(200), 0, 0))
	if !f.rec.Dirty(lc.ID, rt) {
		t.Error("new command with a delta over 10 not reported")
	}
}

// TestLevelControlLighting.cpp:273 TestReportingAtTransitionEnd.
func TestCHIPReportingAtTransitionEnd(t *testing.T) {
	f := base(t, Config{})
	f.rec.Clear()
	f.init(200)
	if !f.rec.Dirty(lc.ID, uint32(lc.AttributeCurrentLevel)) {
		t.Error("init not reported")
	}
	f.rec.Clear()
	f.mustInvoke(lc.CommandMoveToLevel, mtl(201, ds(5), 0, 0))
	f.clk.Advance(500 * time.Millisecond)
	if !f.levelIs(201) || f.s.TransitionActive() || !f.rec.Dirty(lc.ID, uint32(lc.AttributeCurrentLevel)) {
		t.Error("final level not reported")
	}
}

// TestLevelControlOnOff.cpp:36 TestExecuteIfOff, :67 _OverrideOff, :110 _WithoutOnOffFeature.
func TestCHIPExecuteIfOff(t *testing.T) {
	f := coupled(t, Config{})
	f.oo.SetOnOff(false)
	f.init(10)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(20, ds(0), 0, 0))
	if !f.levelIs(10) {
		t.Error("ran while off")
	}
	g := coupled(t, Config{})
	g.init(10)
	_ = et.WriteUint(g.s, uint32(lc.AttributeOptions), uint64(eif))
	g.oo.SetOnOff(false)
	g.mustInvoke(lc.CommandMoveToLevel, mtl(20, ds(0), eif, 0))
	if !g.levelIs(10) {
		t.Error("override 0 did not suppress")
	}
	h := newFixture(t, Config{}, true, false, nil)
	if h.s.Info().FeatureMap&uint32(lc.FeatureOnOff) != 0 {
		t.Error("OO bit set")
	}
	h.oo.SetOnOff(true)
	h.init(10)
	h.oo.SetOnOff(false)
	h.mustInvoke(lc.CommandMoveToLevel, mtl(20, ds(0), 0, 0))
	if !h.levelIs(10) {
		t.Error("without OO: not suppressed")
	}
	h.mustInvoke(lc.CommandMoveToLevel, mtl(30, ds(0), eif, eif))
	if !h.levelIs(30) || h.oo.OnOff() {
		t.Error("without OO: ExecuteIfOff override")
	}
}

// TestLevelControlOnOff.cpp:155 TestOnOffChangedWithoutOnOffFeature.
func TestCHIPOnOffChangedWithoutFeature(t *testing.T) {
	f := newFixture(t, Config{OnOffTransitionTime: dm.Some[uint16](100)}, true, false, nil)
	f.oo.SetOnOff(true)
	f.init(100)
	f.calls = 0
	f.oo.SetOnOff(false)
	f.clk.Advance(10 * time.Second)
	f.oo.SetOnOff(true)
	if f.s.TransitionActive() || f.calls != 0 || !f.levelIs(100) {
		t.Error("level reacted to On/Off without the OO feature")
	}
}

// TestLevelControlOnOff.cpp:193 TestWithOnOffCommandsWithoutOnOffFeature.
func TestCHIPWithOnOffWithoutFeature(t *testing.T) {
	f := newFixture(t, Config{}, true, false, nil)
	if err := f.s.MoveToLevelWithOnOff(10, ds(0), 0, 0); err != nil || !f.oo.OnOff() {
		t.Fatal("MoveToLevelWithOnOff did not turn on")
	}
	if err := f.s.StepWithOnOff(lc.StepModeDown, 255, ds(0), 0, 0); err != nil || !f.levelIs(f.s.MinLevel()) || f.oo.OnOff() {
		t.Error("StepWithOnOff to MinLevel did not turn off")
	}
}

// TestLevelControlOnOff.cpp:243 TestWriteOnLevel.
func TestCHIPWriteOnLevel(t *testing.T) {
	f := coupled(t, Config{})
	if err := et.WriteUint(f.s, uint32(lc.AttributeOnLevel), 50); err != nil {
		t.Fatal(err)
	}
}

// TestLevelControlOnOff.cpp:259 TestMoveToLevelWithOnOffCommand.
func TestCHIPMoveToLevelWithOnOff(t *testing.T) {
	f := coupled(t, Config{})
	f.init(0)
	f.oo.SetOnOff(false)
	f.mustInvoke(lc.CommandMoveToLevelWithOnOff, mtl(10, ds(100), 0, 0))
	if !f.oo.OnOff() {
		t.Fatal("not turned on")
	}
	f.finish(time.Second)
	if !f.levelIs(10) {
		t.Fatal("level 10")
	}
	f.mustInvoke(lc.CommandMoveToLevelWithOnOff, mtl(0, ds(100), 0, 0))
	if !f.oo.OnOff() {
		t.Fatal("turned off before the end")
	}
	f.finish(time.Second)
	if !f.levelIs(0) || f.oo.OnOff() {
		t.Error("not off at MinLevel")
	}
}

// TestLevelControlOnOff.cpp:319 TestMoveWithOnOff, :355 _DownRunsWhileOff, :402 TestMoveDownIsGatedWhileOff,
// :437 _DownNullRateTurnsOff.
func TestCHIPMoveWithOnOff(t *testing.T) {
	f := coupled(t, Config{})
	f.init(0)
	f.oo.SetOnOff(false)
	f.mustInvoke(lc.CommandMoveWithOnOff, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](10)})
	if !f.oo.OnOff() || !f.s.TransitionActive() {
		t.Error("MoveWithOnOff up")
	}

	g := coupled(t, Config{})
	g.init(100)
	g.oo.SetOnOff(false)
	g.mustInvoke(lc.CommandMoveWithOnOff, &lc.MoveRequest{MoveMode: lc.MoveModeDown, Rate: dm.NonNull[uint8](10)})
	if g.oo.OnOff() || !g.s.TransitionActive() {
		t.Fatal("MoveWithOnOff down while off did not run")
	}
	g.finish(time.Second)
	if !g.levelIs(0) || g.oo.OnOff() {
		t.Error("MoveWithOnOff down end")
	}

	h := coupled(t, Config{})
	h.init(100)
	h.oo.SetOnOff(false)
	h.mustInvoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeDown, Rate: dm.NonNull[uint8](10)})
	if h.s.TransitionActive() || !h.levelIs(100) {
		t.Error("Move down while off not gated")
	}

	k := coupled(t, Config{})
	k.oo.SetOnOff(true)
	k.init(100)
	down := &lc.MoveRequest{MoveMode: lc.MoveModeDown, Rate: dm.Null[uint8]()}
	k.mustInvoke(lc.CommandMoveWithOnOff, down)
	if k.s.TransitionActive() || k.oo.OnOff() || !k.levelIs(k.s.MinLevel()) {
		t.Error("null rate down did not turn off")
	}
	k.oo.SetOnOff(true)
	_ = k.s.MoveToLevel(k.s.MinLevel(), ds(0), 0, 0)
	k.mustInvoke(lc.CommandMoveWithOnOff, down)
	if k.oo.OnOff() {
		t.Error("already at MinLevel: not turned off")
	}
}

// TestLevelControlOnOff.cpp:486 TestStopWithOnOffTerminatesTransitionWhileOff, :528 TestStopIsGatedWhileOff.
func TestCHIPStopWhileOff(t *testing.T) {
	for _, cmd := range []lc.CommandID{lc.CommandStopWithOnOff, lc.CommandStop} {
		f := coupled(t, Config{})
		f.init(100)
		f.oo.SetOnOff(false)
		f.mustInvoke(lc.CommandMove, &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](10), OptionsMask: eif, OptionsOverride: eif})
		if !f.s.TransitionActive() || f.oo.OnOff() {
			t.Fatal("move while off with override")
		}
		f.mustInvoke(cmd, &lc.StopRequest{})
		if f.s.TransitionActive() != (cmd == lc.CommandStop) {
			t.Errorf("command %d: transition active %v", cmd, f.s.TransitionActive())
		}
	}
}

// TestLevelControlOnOff.cpp:564 TestStepWithOnOff, :602 TestOnOffAttributes.
func TestCHIPStepWithOnOff(t *testing.T) {
	f := coupled(t, Config{OnOffTransitionTime: dm.Some[uint16](0), OnTransitionTime: dm.Some(ds(0)), OffTransitionTime: dm.Some(ds(0))})
	want := ids(lc.AttributeCurrentLevel, lc.AttributeOptions, lc.AttributeOnLevel, lc.AttributeOnTransitionTime,
		lc.AttributeOffTransitionTime, lc.AttributeOnOffTransitionTime)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, want) {
		t.Errorf("attributes %v", got)
	}
	f.init(0)
	f.oo.SetOnOff(false)
	f.mustInvoke(lc.CommandStepWithOnOff, &lc.StepRequest{StepMode: lc.StepModeUp, StepSize: 10, TransitionTime: ds(0)})
	if !f.oo.OnOff() || !f.levelIs(10) {
		t.Error("StepWithOnOff up")
	}
}

// TestLevelControlOnOff.cpp:624 TestOnOffChanged (steps 1-2; we have no Shutdown).
func TestCHIPOnOffChanged(t *testing.T) {
	f := coupled(t, Config{OnOffTransitionTime: dm.Some[uint16](100)})
	f.oo.SetOnOff(true)
	f.init(200)
	f.oo.SetOnOff(false)
	if !f.s.TransitionActive() {
		t.Fatal("Off did not fade")
	}
	f.finish(time.Second)
	if !f.levelIs(200) {
		t.Fatal("level before the Off not restored")
	}
	f.oo.SetOnOff(true)
	if !f.s.TransitionActive() {
		t.Fatal("On did not fade")
	}
	f.finish(time.Second)
	if !f.levelIs(200) {
		t.Error("On did not reach the stored level")
	}
}

// TestLevelControlOnOff.cpp:699 TestOnWithoutOnLevelUsesCurrentLevel, :730 TestRestorationBehaviorWhenOnLevelNull.
func TestCHIPOnLevelNull(t *testing.T) {
	f := coupled(t, Config{OnOffTransitionTime: dm.Some[uint16](0)})
	f.init(0)
	f.oo.SetOnOff(true)
	if !f.levelIs(0) || !f.oo.OnOff() {
		t.Error("On with OnLevel null")
	}
	g := coupled(t, Config{Lighting: true})
	g.init(100)
	g.oo.SetOnOff(false)
	if !g.levelIs(100) {
		t.Error("Off with OnLevel null did not restore 100")
	}
}

// TestLevelControlOnOff.cpp:768 TestMoveToLevelWithOnOffReentrancy.
func TestCHIPReentrancy(t *testing.T) {
	f := coupled(t, Config{})
	f.init(0)
	f.oo.SetOnOff(false)
	f.mustInvoke(lc.CommandMoveToLevelWithOnOff, mtl(254, ds(100), 0, 0))
	if !f.s.TransitionActive() {
		t.Fatal("no transition")
	}
	f.finish(100 * time.Millisecond)
	if !f.levelIs(254) {
		t.Error("did not reach 254")
	}
}

// TestLevelControlOnOff.cpp:818 TestOnAfterMoveToLevelWithOnOffToMinLevel.
func TestCHIPOnAfterMinLevel(t *testing.T) {
	f := coupled(t, Config{})
	f.oo.SetOnOff(true)
	f.init(200)
	f.oo.SetOnOff(false)
	f.finish(time.Second)
	f.oo.SetOnOff(true)
	f.finish(time.Second)
	if !f.levelIs(200) || !f.oo.OnOff() {
		t.Fatal("priming")
	}
	f.mustInvoke(lc.CommandMoveToLevelWithOnOff, mtl(f.s.MinLevel(), ds(100), 0, 0))
	f.finish(time.Second)
	if f.oo.OnOff() {
		t.Fatal("not off")
	}
	f.oo.SetOnOff(true)
	f.finish(time.Second)
	if !f.levelIs(f.s.MinLevel()) || !f.oo.OnOff() {
		t.Error("On after MinLevel must stay at MinLevel")
	}
}

// TestLevelControlOnOff.cpp:889 TestOnUsesLevelSetWhileOff, :921 TestOnDuringOffFadeRestoresLevelBeforeOff.
func TestCHIPOnAfterOff(t *testing.T) {
	f := coupled(t, Config{OnOffTransitionTime: dm.Some[uint16](0)})
	f.oo.SetOnOff(true)
	_ = f.s.MoveToLevel(200, ds(0), eif, eif)
	f.oo.SetOnOff(false)
	_ = f.s.MoveToLevel(50, ds(0), eif, eif)
	f.oo.SetOnOff(true)
	if !f.levelIs(50) {
		t.Error("On did not use the level set while off")
	}

	g := coupled(t, Config{OnOffTransitionTime: dm.Some[uint16](100)})
	g.oo.SetOnOff(true)
	_ = g.s.MoveToLevel(200, ds(0), eif, eif)
	g.oo.SetOnOff(false)
	g.clk.Advance(3 * time.Second)
	if v, _ := g.s.CurrentLevel().Get(); v >= 200 || v <= g.s.MinLevel() {
		t.Fatalf("mid fade %d", v)
	}
	g.oo.SetOnOff(true)
	g.finish(time.Second)
	if !g.levelIs(200) || !g.oo.OnOff() {
		t.Error("On during the Off fade must restore 200")
	}
}

// TestLevelControlOnOff.cpp:967 TestImmediateMoveToMinLevelWithOnOff.
func TestCHIPImmediateMinLevelWithOnOff(t *testing.T) {
	f := coupled(t, Config{MinLevel: dm.Some[uint8](1)})
	f.init(100)
	f.oo.SetOnOff(false)
	f.mustInvoke(lc.CommandMoveToLevelWithOnOff, mtl(1, ds(0), 0, 0))
	if !f.levelIs(1) || f.oo.OnOff() {
		t.Error("immediate MinLevel with OnOff")
	}
}

func scenePair(v uint8) []sm.AttributeValuePairStruct {
	return []sm.AttributeValuePairStruct{{AttributeID: dm.AttributeID(lc.AttributeCurrentLevel), ValueUnsigned8: dm.Some(v)}}
}

// TestLevelControlScenes.cpp:32, :61, :92, :134, :169.
func TestCHIPScenes(t *testing.T) {
	f := base(t, Config{})
	if len(f.s.SceneSave()) != 0 {
		t.Error("null level saved")
	}
	f.init(55)
	if p := f.s.SceneSave(); len(p) != 1 || p[0].ValueUnsigned8.Or(0) != 55 {
		t.Errorf("saved %+v", p)
	}
	g := base(t, Config{})
	g.init(0)
	_ = g.s.SceneApply(scenePair(20), time.Second)
	if !g.s.TransitionActive() {
		t.Fatal("no transition")
	}
	g.finish(100 * time.Millisecond)
	if !g.levelIs(20) {
		t.Error("scene level 20")
	}
	h := base(t, Config{OnOffTransitionTime: dm.Some[uint16](100)})
	h.init(0)
	_ = h.s.SceneApply(scenePair(50), 0)
	if h.s.TransitionActive() || !h.levelIs(50) {
		t.Error("immediate scene")
	}
	k := coupled(t, Config{})
	k.init(0)
	k.oo.SetOnOff(false)
	_ = k.s.SceneApply(scenePair(50), 0)
	if !k.levelIs(50) {
		t.Error("scene while off")
	}
}

// Start: a stored CurrentLevel wins over InitialLevel, StartUpCurrentLevel over both (Lighting).
func TestRestart(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{Lighting: true}, false, false, store)
	f.init(128)
	if g := newFixture(t, Config{Lighting: true, InitialLevel: dm.NonNull[uint8](5)}, false, false, store); !g.levelIs(128) || g.level != 128 {
		t.Error("CurrentLevel not restored")
	}
	_ = f.s.SetStartUpCurrentLevel(dm.NonNull[uint8](30))
	if g := newFixture(t, Config{Lighting: true}, false, false, store); !g.levelIs(30) {
		t.Error("StartUpCurrentLevel not applied")
	}
}

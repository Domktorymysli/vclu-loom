package onoff

// Ports of connectedhomeip src/app/clusters/on-off-server/tests/TestOnOffCluster.cpp and
// TestOnOffLightingCluster.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests). Each test names the CHIP test and line.
// CHIP's OnOffDelegate is our Output (it also gets the start value) plus OnChange listeners;
// its TimerDelegateMock is clock.Fake.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// mockOutput is CHIP's MockOnOffDelegate: the last value and how many times it was told.
type mockOutput struct {
	on    bool
	calls int
}

func (m *mockOutput) fn(on bool) error { m.on = on; m.calls++; return nil }

type scenesMock struct {
	store, recall int
	failRecall    bool
}

func (m *scenesMock) StoreGlobalScene(uint8) error { m.store++; return nil }
func (m *scenesMock) RecallGlobalScene(uint8) error {
	m.recall++
	if m.failRecall {
		return errors.New("bad request")
	}
	return nil
}

type fixture struct {
	t     *testing.T
	s     *Server
	out   *mockOutput
	env   *endpoint.Env
	clk   interface{ Advance(time.Duration) }
	rec   *et.Recorder
	store storage.Store
}

func newFixture(t *testing.T, cfg Config, store storage.Store) *fixture {
	t.Helper()
	env, clk, rec := et.Env(store)
	f := &fixture{t: t, out: &mockOutput{}, env: env, clk: clk, rec: rec, store: env.Store}
	cfg.Output = f.out.fn
	f.s = New(env, cfg)
	return f
}

func (f *fixture) invoke(cmd onoff.CommandID, req im.Encoder) error {
	f.t.Helper()
	_, err := et.Invoke(f.s, uint32(cmd), req)
	return err
}

func (f *fixture) mustInvoke(cmd onoff.CommandID, req im.Encoder) {
	f.t.Helper()
	if err := f.invoke(cmd, req); err != nil {
		f.t.Fatalf("invoke %d: %v", cmd, err)
	}
}

func (f *fixture) u16(a onoff.AttributeID) uint16 {
	f.t.Helper()
	v, _, err := et.ReadUint(f.s, uint32(a))
	if err != nil {
		f.t.Fatal(err)
	}
	return uint16(v)
}

func (f *fixture) b(a onoff.AttributeID) bool {
	f.t.Helper()
	v, err := et.ReadBool(f.s, uint32(a))
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func (f *fixture) ticks(n int) {
	for range n {
		f.clk.Advance(tick)
	}
}

func ids[T ~uint32](v ...T) []uint32 {
	out := make([]uint32, len(v))
	for i, x := range v {
		out[i] = uint32(x)
	}
	return out
}

func lighting(t *testing.T) (*fixture, *scenesMock, *effectMock) {
	sc, ef := &scenesMock{}, &effectMock{}
	f := newFixture(t, Config{Lighting: true, Scenes: sc, Effect: ef.fn}, nil)
	return f, sc, ef
}

type effectMock struct {
	id     onoff.EffectIdentifierEnum
	called bool
	err    error
}

func (m *effectMock) fn(id onoff.EffectIdentifierEnum, _ uint8) error {
	m.id, m.called = id, true
	return m.err
}

// TestOnOffCluster.cpp:82 TestAttributesList, :89 TestAcceptedCommands, :99 TestReadAttributes.
func TestCHIPBaseMetadata(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, ids(onoff.AttributeOnOff)) {
		t.Errorf("attributes %v", got)
	}
	if got := et.CommandIDs(f.s); !et.SameSet(got, ids(onoff.CommandOff, onoff.CommandOn, onoff.CommandToggle)) {
		t.Errorf("commands %v", got)
	}
	if f.b(onoff.AttributeOnOff) || f.s.Info().FeatureMap != 0 || f.s.Info().Revision != onoff.Revision {
		t.Errorf("OnOff %v FeatureMap %d Revision %d", f.s.OnOff(), f.s.Info().FeatureMap, f.s.Info().Revision)
	}
}

// TestOnOffCluster.cpp:114 TestCommands; :1279 TestToggleCommand (lighting).
func TestCHIPCommands(t *testing.T) {
	for _, lt := range []bool{false, true} {
		f := newFixture(t, Config{Lighting: lt}, nil)
		steps := []struct {
			cmd  onoff.CommandID
			want bool
		}{{onoff.CommandOn, true}, {onoff.CommandOff, false}, {onoff.CommandToggle, true}, {onoff.CommandToggle, false}}
		for i, s := range steps {
			before := f.out.calls
			f.mustInvoke(s.cmd, nil)
			if f.out.calls != before+1 || f.out.on != s.want || f.b(onoff.AttributeOnOff) != s.want {
				t.Errorf("lighting %v step %d: output %v (%d calls), OnOff %v", lt, i+1, f.out.on, f.out.calls-before, f.s.OnOff())
			}
		}
	}
}

// TestOnOffCluster.cpp:153 TestNoPersistenceUseDefaultsOnStartup and :229 TestDefaultValue.
func TestCHIPDefaults(t *testing.T) {
	store := storage.NewMemory()
	if f := newFixture(t, Config{OnOff: true}, store); !f.b(onoff.AttributeOnOff) {
		t.Error("default true not applied")
	}
	if f := newFixture(t, Config{OnOff: false}, store); f.b(onoff.AttributeOnOff) {
		t.Error("a default is not persisted: restart with default false must read false")
	}
}

// TestOnOffCluster.cpp:188 TestPersistence.
func TestCHIPPersistence(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{}, store)
	f.mustInvoke(onoff.CommandOn, nil)
	if v, err := store.Get(f.s.Key(uint32(onoff.AttributeOnOff))); err != nil || len(v) != 1 || v[0] == 0 {
		t.Fatalf("stored %v %v", v, err)
	}
	if g := newFixture(t, Config{}, store); !g.b(onoff.AttributeOnOff) {
		t.Error("OnOff not restored")
	}
}

// TestOnOffCluster.cpp:272, :279, :284 (OffOnly feature).
func TestCHIPOffOnly(t *testing.T) {
	f := newFixture(t, Config{OffOnly: true}, nil)
	if f.s.Info().FeatureMap != uint32(onoff.FeatureOffOnly) {
		t.Errorf("FeatureMap %d", f.s.Info().FeatureMap)
	}
	if got := et.CommandIDs(f.s); !et.SameSet(got, ids(onoff.CommandOff)) {
		t.Errorf("commands %v", got)
	}
	f.mustInvoke(onoff.CommandOff, nil)
	for _, c := range []onoff.CommandID{onoff.CommandOn, onoff.CommandToggle} {
		if err := f.invoke(c, nil); !errors.Is(err, im.UnsupportedCommand) {
			t.Errorf("command %d: %v", c, err)
		}
	}
}

// TestOnOffCluster.cpp:295 TestMultipleDelegates (listeners; we have no RemoveDelegate).
func TestCHIPMultipleListeners(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	var a, b []bool
	f.s.OnChange(func(on bool) { a = append(a, on) })
	f.s.OnChange(func(on bool) { b = append(b, on) })
	f.mustInvoke(onoff.CommandOn, nil)
	if len(a) != 1 || !a[0] || len(b) != 1 || !b[0] {
		t.Errorf("listeners %v %v", a, b)
	}
}

func pair(attr uint32, v uint8) sm.AttributeValuePairStruct {
	return sm.AttributeValuePairStruct{AttributeID: dm.AttributeID(attr), ValueUnsigned8: dm.Some(v)}
}

// TestOnOffCluster.cpp:324 TestSceneSerializeAddUnsupportedAttribute, :345 TestSceneSerializeAddOnOffAttribute.
func TestCHIPSceneValidate(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	if err := f.s.SceneValidate([]sm.AttributeValuePairStruct{{AttributeID: 0x4011, ValueUnsigned16: dm.Some[uint16](1)}}); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("0x4011: %v", err)
	}
	for _, v := range []uint8{0, 1} {
		if err := f.s.SceneValidate([]sm.AttributeValuePairStruct{pair(0, v)}); err != nil || f.s.OnOff() {
			t.Errorf("OnOff %d: %v", v, err)
		}
	}
}

// TestOnOffCluster.cpp:381 TestSceneSupport, :402, :423 (unknown pairs ignored).
func TestCHIPSceneApply(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	f.mustInvoke(onoff.CommandOn, nil)
	saved := f.s.SceneSave()
	f.mustInvoke(onoff.CommandOff, nil)
	if err := f.s.SceneApply(saved, 0); err != nil || !f.out.on {
		t.Fatalf("recall: %v, on %v", err, f.out.on)
	}
	g := newFixture(t, Config{}, nil)
	if err := g.s.SceneApply([]sm.AttributeValuePairStruct{pair(1, 1)}, 0); err != nil || g.out.on {
		t.Errorf("unknown pair alone: %v, on %v", err, g.out.on)
	}
	if err := g.s.SceneApply([]sm.AttributeValuePairStruct{pair(1, 0), pair(0, 1)}, 0); err != nil || !g.out.on {
		t.Errorf("unknown pair then OnOff: %v, on %v", err, g.out.on)
	}
}

// TestOnOffCluster.cpp:444 TestSceneTransition and :471 TestSceneTransitionCancellation.
func TestCHIPSceneTransition(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	f.mustInvoke(onoff.CommandOn, nil)
	saved := f.s.SceneSave()
	f.mustInvoke(onoff.CommandOff, nil)
	if err := f.s.SceneApply(saved, time.Second); err != nil || f.out.on {
		t.Fatalf("before the transition: %v %v", err, f.out.on)
	}
	f.clk.Advance(time.Second)
	if !f.out.on {
		t.Error("not on after the transition")
	}

	g := newFixture(t, Config{}, nil)
	g.s.SetOnOff(true)
	saved = g.s.SceneSave()
	g.s.SetOnOff(false)
	_ = g.s.SceneApply(saved, time.Second)
	if g.out.on || !g.s.SceneTransitionPending() {
		t.Fatal("transition not pending")
	}
	g.mustInvoke(onoff.CommandOff, nil)
	if g.s.SceneTransitionPending() {
		t.Error("Off did not cancel the transition")
	}
	g.clk.Advance(time.Second)
	if g.out.on {
		t.Error("cancelled transition still turned on")
	}
}

// TestOnOffLightingCluster.cpp:187 TestFeatureMap, :339 TestLightingAttributes.
func TestCHIPLightingAttributes(t *testing.T) {
	f, _, _ := lighting(t)
	if f.s.Info().FeatureMap&uint32(onoff.FeatureLighting) == 0 {
		t.Error("no Lighting bit")
	}
	if !f.b(onoff.AttributeGlobalSceneControl) || f.u16(onoff.AttributeOnTime) != 0 || f.u16(onoff.AttributeOffWaitTime) != 0 {
		t.Error("lighting attribute defaults")
	}
	if _, set, _ := et.ReadUint(f.s, uint32(onoff.AttributeStartUpOnOff)); set {
		t.Error("StartUpOnOff not null")
	}
}

func storeByte(t *testing.T, s storage.Store, attr onoff.AttributeID, v byte) {
	t.Helper()
	b := endpoint.NewBase(&endpoint.Env{Endpoint: 1, Store: s}, onoff.ID)
	if err := b.Save(uint32(attr), []byte{v}); err != nil {
		t.Fatal(err)
	}
}

// TestOnOffLightingCluster.cpp:194 Startup_OnOffValue.
func TestCHIPStartupOnOffValue(t *testing.T) {
	none := -1
	cases := []struct {
		start   bool
		startUp int
		want    bool
	}{
		{true, none, true}, {false, none, false},
		{true, 0, false}, {false, 0, false}, {true, 1, true}, {false, 1, true},
		{true, 2, false}, {false, 2, true},
		{true, 123, true}, {false, 234, false}, // invalid values keep OnOff
	}
	for _, c := range cases {
		store := storage.NewMemory()
		v := byte(0)
		if c.start {
			v = 1
		}
		storeByte(t, store, onoff.AttributeOnOff, v)
		if c.startUp != none {
			storeByte(t, store, onoff.AttributeStartUpOnOff, byte(c.startUp))
		}
		f := newFixture(t, Config{Lighting: true}, store)
		listened := false
		f.s.OnChange(func(bool) { listened = true })
		if f.s.OnOff() != c.want || f.out.calls != 1 || f.out.on != c.want || listened {
			t.Errorf("%+v: OnOff %v, output %v (%d calls)", c, f.s.OnOff(), f.out.on, f.out.calls)
		}
	}
}

// TestOnOffLightingCluster.cpp:245 Startup_OTA.
func TestCHIPStartupOTA(t *testing.T) {
	store := storage.NewMemory()
	storeByte(t, store, onoff.AttributeOnOff, 0)
	storeByte(t, store, onoff.AttributeStartUpOnOff, byte(onoff.StartUpOnOffOn))
	f := newFixture(t, Config{Lighting: true, OTA: true}, store)
	if f.s.OnOff() || f.out.calls != 1 || f.out.on {
		t.Errorf("OTA start applied StartUpOnOff: %v", f.s.OnOff())
	}
}

// TestOnOffLightingCluster.cpp:277 Startup_TogglePersists.
func TestCHIPStartupTogglePersists(t *testing.T) {
	store := storage.NewMemory()
	storeByte(t, store, onoff.AttributeOnOff, 0)
	storeByte(t, store, onoff.AttributeStartUpOnOff, byte(onoff.StartUpOnOffToggle))
	f := newFixture(t, Config{Lighting: true}, store)
	if !f.b(onoff.AttributeOnOff) {
		t.Fatal("toggle at start did not turn on")
	}
	if err := f.s.SetStartUpOnOff(dm.Null[onoff.StartUpOnOffEnum]()); err != nil {
		t.Fatal(err)
	}
	if g := newFixture(t, Config{Lighting: true}, store); !g.s.OnOff() || g.out.calls != 1 {
		t.Error("toggled state not persisted")
	}
}

// TestOnOffLightingCluster.cpp:313 TestSetters.
func TestCHIPSetters(t *testing.T) {
	f, _, _ := lighting(t)
	f.s.SetOnTime(100)
	f.s.SetOffWaitTime(200)
	if f.u16(onoff.AttributeOnTime) != 100 || f.u16(onoff.AttributeOffWaitTime) != 200 {
		t.Error("OnTime/OffWaitTime setters")
	}
	if err := f.s.SetStartUpOnOff(dm.NonNull(onoff.StartUpOnOffOn)); err != nil {
		t.Fatal(err)
	}
	if v, set, _ := et.ReadUint(f.s, uint32(onoff.AttributeStartUpOnOff)); !set || v != 1 {
		t.Errorf("StartUpOnOff %d %v", v, set)
	}
	_ = f.s.SetStartUpOnOff(dm.Null[onoff.StartUpOnOffEnum]())
	if _, set, _ := et.ReadUint(f.s, uint32(onoff.AttributeStartUpOnOff)); set {
		t.Error("StartUpOnOff not null")
	}
}

// TestOnOffLightingCluster.cpp:359 TestDefaultStartUpOnOffFromContext.
func TestCHIPDefaultStartUpOnOff(t *testing.T) {
	f := newFixture(t, Config{Lighting: true, StartUpOnOff: dm.NonNull(onoff.StartUpOnOffOn)}, nil)
	if v, set, _ := et.ReadUint(f.s, uint32(onoff.AttributeStartUpOnOff)); !set || v != 1 || !f.s.OnOff() || !f.out.on {
		t.Errorf("StartUpOnOff %d %v, OnOff %v", v, set, f.s.OnOff())
	}
}

func timedOff(control onoff.OnOffControlBitmap, on, wait uint16) *onoff.OnWithTimedOffRequest {
	return &onoff.OnWithTimedOffRequest{OnOffControl: control, OnTime: on, OffWaitTime: wait}
}

// TestOnOffLightingCluster.cpp:392 TestOnWithTimedOff.
func TestCHIPOnWithTimedOff(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 20))
	if !f.out.on || !f.s.timer.Active() || f.u16(onoff.AttributeOnTime) != 10 || f.u16(onoff.AttributeOffWaitTime) != 20 {
		t.Fatal("after OnWithTimedOff")
	}
	f.ticks(1)
	if f.u16(onoff.AttributeOnTime) != 9 {
		t.Errorf("OnTime %d after one tick", f.s.onTime)
	}
	f.ticks(9)
	if f.u16(onoff.AttributeOnTime) != 0 || f.out.on || f.u16(onoff.AttributeOffWaitTime) != 0 {
		t.Errorf("OnTime %d OffWaitTime %d on %v", f.s.onTime, f.s.offWaitTime, f.out.on)
	}
}

// TestOnOffLightingCluster.cpp:433 TestOffWithEffect, :451 TestOffWithEffect_DelegateFails.
func TestCHIPOffWithEffect(t *testing.T) {
	f, _, ef := lighting(t)
	f.mustInvoke(onoff.CommandOn, nil)
	f.mustInvoke(onoff.CommandOffWithEffect, &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDyingLight})
	if !ef.called || ef.id != onoff.EffectIdentifierDyingLight || f.out.on {
		t.Error("OffWithEffect")
	}

	g, _, ef := lighting(t)
	g.mustInvoke(onoff.CommandOn, nil)
	ef.err = im.Failure
	err := g.invoke(onoff.CommandOffWithEffect, &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDelayedAllOff})
	if !errors.Is(err, im.Failure) || !ef.called || ef.id != onoff.EffectIdentifierDelayedAllOff || !g.out.on || !g.b(onoff.AttributeGlobalSceneControl) {
		t.Errorf("failing effect: %v, on %v", err, g.out.on)
	}
}

// TestOnOffLightingCluster.cpp:479 TestTimerCancellation, :497 TestOffWaitTime.
func TestCHIPTimerCancellation(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 0))
	f.mustInvoke(onoff.CommandOff, nil)
	if f.out.on || f.s.timer.Active() {
		t.Error("timer not cancelled with OffWaitTime 0")
	}
	g, _, _ := lighting(t)
	g.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 5))
	g.mustInvoke(onoff.CommandOff, nil)
	if g.out.on || !g.s.timer.Active() {
		t.Fatal("OffWaitTime countdown not running")
	}
	g.ticks(5)
	if g.s.timer.Active() || g.u16(onoff.AttributeOffWaitTime) != 0 {
		t.Error("OffWaitTime countdown")
	}
}

// TestOnOffLightingCluster.cpp:526 TestOnTimeAndOffWaitTimeReporting.
func TestCHIPOnTimeReporting(t *testing.T) {
	f, _, _ := lighting(t)
	on, wait := uint32(onoff.AttributeOnTime), uint32(onoff.AttributeOffWaitTime)
	check := func(step string, wantOn, wantWait bool) {
		t.Helper()
		if f.rec.Dirty(onoff.ID, on) != wantOn || f.rec.Dirty(onoff.ID, wait) != wantWait {
			t.Errorf("%s: OnTime reported %v, OffWaitTime %v; want %v %v", step, f.rec.Dirty(onoff.ID, on), f.rec.Dirty(onoff.ID, wait), wantOn, wantWait)
		}
		f.rec.Clear()
	}
	f.rec.Clear()
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 10))
	check("10/10", false, false)
	f.ticks(11)
	check("to 0", true, true)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 4, 4))
	check("4/4", false, false)
	f.ticks(2)
	check("countdown", false, false)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 15, 15))
	check("15/15", true, true)
	f.ticks(5)
	check("countdown", false, false)
	f.ticks(11)
	check("to 0 again", true, true)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 11, 11))
	check("11/11", true, true)
	f.ticks(5)
	check("countdown", false, false)
	f.mustInvoke(onoff.CommandOff, nil)
	check("off", true, false)
	f.ticks(5)
	check("off countdown", false, false)
	f.ticks(10)
	check("off countdown to 0", false, true)
	for _, v := range []uint64{9, 100, 0} {
		if et.WriteUint(f.s, on, v) != nil || et.WriteUint(f.s, wait, v) != nil {
			t.Fatal("write")
		}
		check("write", true, true)
	}
}

// TestOnOffLightingCluster.cpp:848 TestGlobalSceneControl.
func TestCHIPGlobalSceneControl(t *testing.T) {
	f, sc, _ := lighting(t)
	f.mustInvoke(onoff.CommandOffWithEffect, &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDyingLight})
	if f.b(onoff.AttributeGlobalSceneControl) || sc.store != 1 {
		t.Fatal("OffWithEffect: GlobalSceneControl or store")
	}
	f.mustInvoke(onoff.CommandOnWithRecallGlobalScene, nil)
	if !f.b(onoff.AttributeGlobalSceneControl) || sc.recall != 1 {
		t.Error("OnWithRecallGlobalScene")
	}
}

// TestOnOffLightingCluster.cpp:873 TestSetOnOffWithTimeReset.
func TestCHIPSetOnOffWithTimeReset(t *testing.T) {
	f, _, _ := lighting(t)
	f.s.SetOnTime(100)
	f.s.SetOffWaitTime(200)
	f.s.SetOnOffWithTimeReset(false)
	if f.u16(onoff.AttributeOnTime) != 0 || f.u16(onoff.AttributeOffWaitTime) != 200 {
		t.Error("step 2")
	}
	f.s.SetOnTime(0)
	f.s.SetOffWaitTime(200)
	f.s.SetOnOffWithTimeReset(true)
	if f.u16(onoff.AttributeOffWaitTime) != 0 || f.u16(onoff.AttributeOnTime) != 0 {
		t.Error("step 4")
	}
	f.s.SetOnOffWithTimeReset(false)
	f.s.SetOnTime(100)
	f.s.SetOffWaitTime(200)
	f.s.SetOnOffWithTimeReset(true)
	if f.u16(onoff.AttributeOffWaitTime) != 200 || f.u16(onoff.AttributeOnTime) != 100 {
		t.Error("step 6")
	}
}

// TestOnOffLightingCluster.cpp:914 TestOffWithEffect_GlobalSceneControlFalse.
func TestCHIPOffWithEffectGlobalSceneFalse(t *testing.T) {
	f, sc, ef := lighting(t)
	dying := &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDyingLight}
	f.mustInvoke(onoff.CommandOn, nil)
	f.mustInvoke(onoff.CommandOffWithEffect, dying)
	f.mustInvoke(onoff.CommandOn, nil)
	f.mustInvoke(onoff.CommandOffWithEffect, dying)
	if sc.store != 2 {
		t.Fatalf("stores %d", sc.store)
	}
	sc.store, ef.called = 0, false
	f.mustInvoke(onoff.CommandOffWithEffect, &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDelayedAllOff})
	if sc.store != 0 || ef.called || f.out.on {
		t.Error("OffWithEffect with GlobalSceneControl false must act as Off")
	}
}

// TestOnOffLightingCluster.cpp:959 TestOnWithRecallGlobalScene_GlobalSceneControlTrue.
func TestCHIPRecallGlobalSceneDiscarded(t *testing.T) {
	f, sc, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithRecallGlobalScene, nil)
	if sc.recall != 0 || f.out.on || !f.b(onoff.AttributeGlobalSceneControl) {
		t.Error("not discarded")
	}
}

// TestOnOffLightingCluster.cpp:984 _RecallFails and :1241 _NullDelegate.
func TestCHIPRecallGlobalSceneFallback(t *testing.T) {
	for _, scenes := range []GlobalScenes{&scenesMock{failRecall: true}, nil} {
		f := newFixture(t, Config{Lighting: true, Scenes: scenes}, nil)
		f.mustInvoke(onoff.CommandOn, nil)
		f.mustInvoke(onoff.CommandOffWithEffect, &onoff.OffWithEffectRequest{EffectIdentifier: onoff.EffectIdentifierDyingLight})
		if f.b(onoff.AttributeGlobalSceneControl) {
			t.Fatal("GlobalSceneControl true after OffWithEffect")
		}
		f.mustInvoke(onoff.CommandOnWithRecallGlobalScene, nil)
		if !f.out.on || !f.b(onoff.AttributeGlobalSceneControl) {
			t.Errorf("scenes %T: no fallback to on", scenes)
		}
	}
}

// TestOnOffLightingCluster.cpp:1025 _AcceptOnlyWhenOn and :1043 _DelayedOffGuard.
func TestCHIPOnWithTimedOffGuards(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(onoff.OnOffControlAcceptOnlyWhenOn, 10, 20))
	if f.out.on || f.s.timer.Active() {
		t.Error("AcceptOnlyWhenOn while off not discarded")
	}
	g, _, _ := lighting(t)
	g.mustInvoke(onoff.CommandOff, nil)
	if err := et.WriteUint(g.s, uint32(onoff.AttributeOffWaitTime), 5); err != nil {
		t.Fatal(err)
	}
	g.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 20))
	if g.out.on || g.u16(onoff.AttributeOffWaitTime) != 5 || !g.s.timer.Active() {
		t.Errorf("delayed off guard: on %v OffWaitTime %d", g.out.on, g.s.offWaitTime)
	}
}

// TestOnOffLightingCluster.cpp:1073, :1090 writes start and stop the timer; :1204, :1222 writes
// to the other time keep it.
func TestCHIPWriteTimes(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOn, nil)
	_ = et.WriteUint(f.s, uint32(onoff.AttributeOnTime), 100)
	if !f.s.timer.Active() {
		t.Error("OnTime write did not start the timer")
	}
	_ = et.WriteUint(f.s, uint32(onoff.AttributeOnTime), 0)
	if f.s.timer.Active() {
		t.Error("OnTime 0 did not stop the timer")
	}
	g, _, _ := lighting(t)
	g.mustInvoke(onoff.CommandOff, nil)
	_ = et.WriteUint(g.s, uint32(onoff.AttributeOffWaitTime), 100)
	if !g.s.timer.Active() {
		t.Error("OffWaitTime write did not start the timer")
	}
	_ = et.WriteUint(g.s, uint32(onoff.AttributeOffWaitTime), 0)
	if g.s.timer.Active() {
		t.Error("OffWaitTime 0 did not stop the timer")
	}

	h, _, _ := lighting(t)
	h.mustInvoke(onoff.CommandOn, nil)
	h.s.SetOffWaitTime(10)
	h.mustInvoke(onoff.CommandOff, nil)
	_ = et.WriteUint(h.s, uint32(onoff.AttributeOnTime), 5)
	if !h.s.timer.Active() || h.u16(onoff.AttributeOnTime) != 5 {
		t.Error("OnTime write while OffWaitTime runs")
	}
	k, _, _ := lighting(t)
	k.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 0))
	_ = et.WriteUint(k.s, uint32(onoff.AttributeOffWaitTime), 5)
	if !k.s.timer.Active() || k.u16(onoff.AttributeOffWaitTime) != 5 {
		t.Error("OffWaitTime write while OnTime runs")
	}
}

// TestOnOffLightingCluster.cpp:1106 TestWriteStartUpOnOff, :1142 TestWriteInvalidStartUpOnOff.
func TestCHIPWriteStartUpOnOff(t *testing.T) {
	f, _, _ := lighting(t)
	attr := uint32(onoff.AttributeStartUpOnOff)
	for _, v := range []uint64{1, 0, 2} {
		if err := et.WriteUint(f.s, attr, v); err != nil {
			t.Fatal(err)
		}
		if got, set, _ := et.ReadUint(f.s, attr); !set || got != v || f.out.on {
			t.Errorf("wrote %d, read %d %v", v, got, set)
		}
	}
	if err := et.WriteNull(f.s, attr); err != nil {
		t.Fatal(err)
	}
	if _, set, _ := et.ReadUint(f.s, attr); set {
		t.Error("null not written")
	}
	if err := et.WriteUint(f.s, attr, 0x99); !errors.Is(err, im.ConstraintError) {
		t.Errorf("0x99: %v", err)
	}
	_ = et.WriteUint(f.s, attr, 1)
	if err := et.WriteUint(f.s, attr, 0x99); !errors.Is(err, im.ConstraintError) {
		t.Errorf("0x99: %v", err)
	}
	if got, _, _ := et.ReadUint(f.s, attr); got != 1 {
		t.Errorf("value changed by a refused write: %d", got)
	}
}

// TestOnOffLightingCluster.cpp:1171 TestOnWithTimedOff_OnTimeActive.
func TestCHIPOnWithTimedOffOnTimeActive(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 0))
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 5, 0))
	if f.u16(onoff.AttributeOnTime) != 10 {
		t.Errorf("OnTime %d, want 10", f.s.onTime)
	}
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 15, 0))
	if f.u16(onoff.AttributeOnTime) != 15 || !f.s.timer.Active() {
		t.Errorf("OnTime %d, want 15", f.s.onTime)
	}
}

// TestOnOffLightingCluster.cpp:1298 TestOffToTimedOn and :1330 TestOnToTimedOn.
func TestCHIPTimedOn(t *testing.T) {
	for _, startOn := range []bool{false, true} {
		f, _, _ := lighting(t)
		if startOn {
			f.mustInvoke(onoff.CommandOn, nil)
		}
		f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 50, 30))
		if !f.out.on || !f.b(onoff.AttributeOnOff) || f.u16(onoff.AttributeOnTime) != 50 || f.u16(onoff.AttributeOffWaitTime) != 30 ||
			f.s.OnTime() != 50 || f.s.OffWaitTime() != 30 || !f.s.timer.Active() {
			t.Errorf("start on %v: OnTime %d OffWaitTime %d", startOn, f.s.onTime, f.s.offWaitTime)
		}
	}
}

// The write paths refuse wrong types and out-of-range values without changing state.
func TestWriteErrors(t *testing.T) {
	f, _, _ := lighting(t)
	if err := et.Write(f.s, uint32(onoff.AttributeOnTime), func(w *tlv.Writer, t tlv.Tag) { w.Bool(t, true) }); !errors.Is(err, im.InvalidDataType) {
		t.Errorf("bool OnTime: %v", err)
	}
	if err := et.WriteUint(f.s, uint32(onoff.AttributeOnTime), 0x10000); !errors.Is(err, im.ConstraintError) {
		t.Errorf("0x10000: %v", err)
	}
	if err := et.WriteUint(f.s, uint32(onoff.AttributeOnOff), 1); !errors.Is(err, im.UnsupportedWrite) {
		t.Errorf("OnOff write: %v", err)
	}
	if err := f.invoke(onoff.CommandOnWithTimedOff, timedOff(0, 0xFFFF, 0)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("OnTime 0xFFFF: %v", err)
	}
}

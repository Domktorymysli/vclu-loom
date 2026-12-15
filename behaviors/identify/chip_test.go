package identify

// Ports of connectedhomeip src/app/clusters/identify-server/tests/TestIdentifyCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests). CHIP's
// IdentifyDelegate is our Output (start/stop) and Effect; the timer mock is clock.Fake.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clusters/identify"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

type fixture struct {
	t                    *testing.T
	s                    *Server
	clk                  interface{ Advance(time.Duration) }
	rec                  *et.Recorder
	started, stopped, fx bool
}

func newFixture(t *testing.T, withEffect bool, typ identify.IdentifyTypeEnum) *fixture {
	env, clk, rec := et.Env(nil)
	f := &fixture{t: t, clk: clk, rec: rec}
	cfg := Config{Type: typ, Output: func(on bool) error {
		if on {
			f.started = true
		} else {
			f.stopped = true
		}
		return nil
	}}
	if withEffect {
		cfg.Effect = func(Effect) error { f.fx = true; return nil }
	}
	f.s = New(env, cfg)
	return f
}

func (f *fixture) write(v uint64) {
	f.t.Helper()
	if err := et.WriteUint(f.s, uint32(identify.AttributeIdentifyTime), v); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) time() uint64 {
	f.t.Helper()
	v, _, err := et.ReadUint(f.s, uint32(identify.AttributeIdentifyTime))
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func (f *fixture) trigger(id identify.EffectIdentifierEnum, v identify.EffectVariantEnum) {
	f.t.Helper()
	if _, err := et.Invoke(f.s, uint32(identify.CommandTriggerEffect), &identify.TriggerEffectRequest{EffectIdentifier: id, EffectVariant: v}); err != nil {
		f.t.Fatal(err)
	}
}

// TestIdentifyCluster.cpp:79 AttributeListTest, :92, :104 accepted commands, :119 ReadAttributesTest, :492 TestGetters.
func TestCHIPMetadata(t *testing.T) {
	f := newFixture(t, false, identify.IdentifyTypeVisibleIndicator)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, []uint32{0, 1}) {
		t.Errorf("attributes %v", got)
	}
	if got := et.CommandIDs(f.s); !et.SameSet(got, []uint32{uint32(identify.CommandIdentify)}) {
		t.Errorf("commands %v", got)
	}
	if got := et.CommandIDs(newFixture(t, true, 0).s); !et.SameSet(got, []uint32{0, 0x40}) {
		t.Errorf("commands with an effect handler %v", got)
	}
	if v, _, _ := et.ReadUint(f.s, uint32(identify.AttributeIdentifyType)); v != uint64(identify.IdentifyTypeVisibleIndicator) {
		t.Errorf("IdentifyType %d", v)
	}
	if f.s.Info().FeatureMap != 0 || f.s.Info().Revision != identify.Revision {
		t.Error("globals")
	}
	if _, _, err := et.ReadUint(f.s, 0xFFFF); err == nil {
		t.Error("read of a missing attribute")
	}
}

// TestIdentifyCluster.cpp:145 WriteUnchangedIdentifyTimeDoesNotNotify.
func TestCHIPWriteUnchanged(t *testing.T) {
	f := newFixture(t, false, 0)
	f.rec.Clear()
	f.write(10)
	if len(f.rec.Changes) != 1 || f.rec.Changes[0].Attribute != uint32(identify.AttributeIdentifyTime) || f.rec.Changes[0].Endpoint != 1 {
		t.Fatalf("changes %+v", f.rec.Changes)
	}
	f.rec.Clear()
	f.write(10)
	if len(f.rec.Changes) != 0 {
		t.Error("unchanged write notified")
	}
}

// TestIdentifyCluster.cpp:168: IdentifyType is read-only (UNSUPPORTED_WRITE here; the IM answers
// before CHIP's cluster would say UNSUPPORTED_ATTRIBUTE).
func TestCHIPWriteReadOnly(t *testing.T) {
	f := newFixture(t, false, 0)
	if err := et.WriteUint(f.s, uint32(identify.AttributeIdentifyType), 0); !errors.Is(err, im.UnsupportedWrite) {
		t.Errorf("IdentifyType: %v", err)
	}
}

// TestIdentifyCluster.cpp:185 IdentifyTimeCountdownTest.
func TestCHIPCountdown(t *testing.T) {
	f := newFixture(t, false, 0)
	f.write(5)
	for i := range 5 {
		f.clk.Advance(time.Second)
		if f.time() != uint64(4-i) {
			t.Fatalf("second %d: %d", i+1, f.time())
		}
	}
	if f.s.timer.Active() {
		t.Error("timer still active")
	}
}

// TestIdentifyCluster.cpp:206, :230, :245 start and stop callbacks.
func TestCHIPStartStop(t *testing.T) {
	f := newFixture(t, true, 0)
	f.write(10)
	if !f.started {
		t.Error("start")
	}
	f.started = false
	f.write(5)
	if f.started {
		t.Error("start called twice")
	}
	f.write(0)
	if !f.stopped {
		t.Error("stop")
	}
	f.write(2)
	f.stopped = false
	f.clk.Advance(time.Second)
	if f.stopped {
		t.Error("stopped early")
	}
	f.clk.Advance(time.Second)
	if !f.stopped {
		t.Error("not stopped by the timer")
	}
	g := newFixture(t, true, 0)
	g.write(0)
	if g.stopped {
		t.Error("stop without identifying")
	}
}

// TestIdentifyCluster.cpp:261 InvokeIdentifyCommandTest.
func TestCHIPIdentifyCommand(t *testing.T) {
	f := newFixture(t, false, 0)
	if _, err := et.Invoke(f.s, uint32(identify.CommandIdentify), &identify.IdentifyRequest{IdentifyTime: 10}); err != nil || f.time() != 10 {
		t.Errorf("%v %d", err, f.time())
	}
}

// TestIdentifyCluster.cpp:282, :301, :324 TriggerEffect with each effect and an unknown variant.
func TestCHIPTriggerEffect(t *testing.T) {
	f := newFixture(t, true, 0)
	for _, e := range []identify.EffectIdentifierEnum{identify.EffectIdentifierBlink, identify.EffectIdentifierBreathe,
		identify.EffectIdentifierOkay, identify.EffectIdentifierChannelChange} {
		f.fx = false
		f.trigger(e, identify.EffectVariantDefault)
		if !f.fx {
			t.Errorf("effect %d not played", e)
		}
	}
	f.fx = false
	f.trigger(identify.EffectIdentifierBlink, 0xFF)
	if !f.fx {
		t.Error("unknown variant not played")
	}
}

// TestIdentifyCluster.cpp:341 TriggerEffectWhileIdentifyingTest, :364 FinishEffect, :385 StopEffect.
func TestCHIPTriggerEffectWhileIdentifying(t *testing.T) {
	for _, c := range []struct {
		id   identify.EffectIdentifierEnum
		want uint64
		fx   bool
	}{{identify.EffectIdentifierBlink, 0, true}, {identify.EffectIdentifierFinishEffect, 1, false}, {identify.EffectIdentifierStopEffect, 0, false}} {
		f := newFixture(t, true, 0)
		f.write(10)
		f.trigger(c.id, identify.EffectVariantDefault)
		if f.time() != c.want || f.fx != c.fx {
			t.Errorf("effect %d: IdentifyTime %d, played %v", c.id, f.time(), f.fx)
		}
	}
}

// TestIdentifyCluster.cpp:406 StopIdentifyingTest.
func TestCHIPStopIdentifying(t *testing.T) {
	f := newFixture(t, true, 0)
	f.write(10)
	f.s.StopIdentifying()
	if f.time() != 0 || !f.stopped {
		t.Error("StopIdentifying")
	}
}

// TestIdentifyCluster.cpp:431 IdentifyTimeAttributeReportingTest.
func TestCHIPReporting(t *testing.T) {
	f := newFixture(t, false, 0)
	attr := uint32(identify.AttributeIdentifyTime)
	f.rec.Clear()
	f.write(10)
	if !f.rec.Dirty(identify.ID, attr) {
		t.Error("0 to 10 not reported")
	}
	f.rec.Clear()
	f.clk.Advance(time.Second)
	if f.time() != 9 || f.rec.Dirty(identify.ID, attr) {
		t.Error("countdown reported")
	}
	f.rec.Clear()
	f.clk.Advance(9 * time.Second)
	if f.time() != 0 || !f.rec.Dirty(identify.ID, attr) {
		t.Error("end of countdown not reported")
	}
	f.write(5)
	f.rec.Clear()
	f.write(0)
	if !f.rec.Dirty(identify.ID, attr) {
		t.Error("write to 0 not reported")
	}
	f.rec.Clear()
	if _, err := et.Invoke(f.s, uint32(identify.CommandIdentify), &identify.IdentifyRequest{IdentifyTime: 15}); err != nil || !f.rec.Dirty(identify.ID, attr) {
		t.Error("Identify command not reported")
	}
}

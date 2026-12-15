package onoff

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
)

// A lamp switched off and on at the wall does not inherit the OnTime of an earlier
// OnWithTimedOff: the external change resets the times as SetOnOffWithTimeReset.
func TestReportResetsCountdown(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 50, 0))
	if err := f.s.Report(false); err != nil {
		t.Fatal(err)
	}
	_ = f.s.Report(true)
	f.clk.Advance(10 * time.Second)
	if !f.s.OnOff() || f.s.OnTime() != 0 {
		t.Errorf("on %v, OnTime %d", f.s.OnOff(), f.s.OnTime())
	}
}

// A stored StartUpOnOff byte that is not a value (3-254) reads as null.
func TestStoredStartUpOnOffInvalid(t *testing.T) {
	store := storage.NewMemory()
	storeByte(t, store, onoff.AttributeStartUpOnOff, 123)
	f := newFixture(t, Config{Lighting: true}, store)
	if _, set, _ := et.ReadUint(f.s, uint32(onoff.AttributeStartUpOnOff)); set {
		t.Error("StartUpOnOff 123 not read as null")
	}
}

// Without a node loop Report refuses instead of racing with the loop.
func TestReportNeedsLoop(t *testing.T) {
	env, _, _ := et.Env(nil)
	env.Post = nil
	s := New(env, Config{})
	if err := s.Report(true); !errors.Is(err, endpoint.ErrNoLoop) || s.OnOff() {
		t.Errorf("%v %v", err, s.OnOff())
	}
}

// A scene pair must carry only ValueUnsigned8, 0 or 1.
func TestSceneValueType(t *testing.T) {
	f := newFixture(t, Config{}, nil)
	for p, want := range map[*sm.AttributeValuePairStruct]error{
		{ValueUnsigned16: dm.Some[uint16](1)}:                               im.InvalidCommand,
		{ValueUnsigned8: dm.Some[uint8](1), ValueSigned8: dm.Some[int8](1)}: im.InvalidCommand,
		{ValueUnsigned8: dm.Some[uint8](2)}:                                 im.ConstraintError,
		{ValueUnsigned8: dm.Some[uint8](1)}:                                 nil,
	} {
		if err := f.s.SceneValidate([]sm.AttributeValuePairStruct{*p}); !errors.Is(err, want) && (err != nil || want != nil) {
			t.Errorf("%+v: %v, want %v", *p, err, want)
		}
	}
}

// Stop ends the countdown: nothing switches after it.
func TestStop(t *testing.T) {
	f, _, _ := lighting(t)
	f.mustInvoke(onoff.CommandOnWithTimedOff, timedOff(0, 10, 0))
	f.s.Stop()
	f.clk.Advance(time.Minute)
	if !f.s.OnOff() {
		t.Error("countdown ran after Stop")
	}
}

// Test_TC_OO_2_3 step 15: 30 s after Off with OffWaitTime 300, OffWaitTime reads 0. The loop
// runs each tick a little late; the countdown must not add that delay to every tenth.
func TestOffWaitTimeNoDrift(t *testing.T) {
	env, clk, _ := et.Env(nil)
	var queue []func()
	env.Post = func(f func()) { queue = append(queue, f) }
	s := New(env, Config{Lighting: true, OnOff: true})
	invoke := func(cmd onoff.CommandID, req im.Encoder) {
		if _, err := et.Invoke(s, uint32(cmd), req); err != nil {
			t.Fatal(err)
		}
	}
	invoke(onoff.CommandOnWithTimedOff, timedOff(0, 300, 300))
	invoke(onoff.CommandOff, nil)
	run := func(d time.Duration) {
		for end := clk.Now().Add(d); clk.Now().Before(end); {
			clk.Advance(3 * time.Millisecond) // the loop gets to the tick up to 3 ms late
			for len(queue) > 0 {
				f := queue[0]
				queue = queue[1:]
				f()
			}
		}
	}
	run(29900 * time.Millisecond)
	if s.offWaitTime == 0 {
		t.Fatal("OffWaitTime ran out early")
	}
	run(110 * time.Millisecond)
	if s.offWaitTime != 0 {
		t.Errorf("OffWaitTime %d after 30.01 s, want 0", s.offWaitTime)
	}
}

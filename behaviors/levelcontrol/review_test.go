package levelcontrol

import (
	"testing"
	"time"

	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// countingStore counts writes.
type countingStore struct {
	*storage.Memory
	sets int
}

func (c *countingStore) Set(k string, v []byte) error { c.sets++; return c.Memory.Set(k, v) }

// A fade is persisted a bounded number of times, not once per step (SD card wear, loop stalls).
func TestFadeWritesBounded(t *testing.T) {
	store := &countingStore{Memory: storage.NewMemory()}
	f := newFixture(t, Config{Lighting: true}, true, true, store)
	f.oo.SetOnOff(true)
	f.init(254)
	store.sets = 0
	f.mustInvoke(lc.CommandMoveToLevel, mtl(1, ds(10), 0, 0)) // 253 steps in 1 s
	f.finish(10 * time.Millisecond)
	f.clk.Advance(time.Minute)
	if !f.levelIs(1) || store.sets > 2 {
		t.Errorf("level %v, %d writes for one fade", f.s.CurrentLevel(), store.sets)
	}
	if g := newFixture(t, Config{Lighting: true}, false, false, store); !g.levelIs(1) {
		t.Error("final level not persisted")
	}
	// A Stop in the middle persists where the fade stopped.
	f.mustInvoke(lc.CommandMoveToLevel, mtl(200, ds(100), 0, 0))
	f.clk.Advance(5 * time.Second)
	f.mustInvoke(lc.CommandStop, &lc.StopRequest{})
	cur, _ := f.s.CurrentLevel().Get()
	if g := newFixture(t, Config{Lighting: true}, false, false, store); !g.levelIs(cur) {
		t.Errorf("stopped level %d not persisted", cur)
	}
}

// The application echoing each level it was given, a moment later, must not stop the fade.
func TestReportEchoKeepsFade(t *testing.T) {
	env, clk, _ := et.Env(nil)
	var echo []uint8
	s := New(env, Config{Lighting: true, Output: func(v uint8) error { echo = append(echo, v); return nil }})
	_ = s.MoveToLevel(254, ds(0), eif, eif)
	_ = s.MoveToLevel(1, ds(50), eif, eif)
	for i := 0; s.TransitionActive() && i < 100; i++ {
		clk.Advance(100 * time.Millisecond)
		for _, v := range echo {
			if err := s.Report(v); err != nil {
				t.Fatal(err)
			}
		}
		echo = nil
	}
	if v, _ := s.CurrentLevel().Get(); v != 1 {
		t.Errorf("fade stopped at %d", v)
	}
	if err := s.Report(100); err != nil || s.CurrentLevel() != dm.NonNull[uint8](100) {
		t.Errorf("report 100: %v %v", err, s.CurrentLevel())
	}
}

// Report is clamped to MinLevel..MaxLevel and survives a restart.
func TestReportClamped(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{Lighting: true}, false, false, store)
	_ = f.s.Report(0)
	if !f.levelIs(1) {
		t.Error("Report(0) below MinLevel")
	}
	_ = f.s.Report(255)
	if !f.levelIs(254) {
		t.Error("Report(255) above MaxLevel")
	}
	if g := newFixture(t, Config{Lighting: true}, false, false, store); !g.levelIs(254) {
		t.Error("restart after Report(255)")
	}
}

// A scene transition longer than 6553.5 s keeps its length.
func TestLongSceneTransition(t *testing.T) {
	f := base(t, Config{})
	f.init(0)
	pairs := []sm.AttributeValuePairStruct{{AttributeID: dm.AttributeID(lc.AttributeCurrentLevel), ValueUnsigned8: dm.Some[uint8](200)}}
	_ = f.s.SceneApply(pairs, 2*time.Hour)
	f.clk.Advance(time.Hour)
	if v, _ := f.s.CurrentLevel().Get(); !f.s.TransitionActive() || v < 90 || v > 110 {
		t.Errorf("after 1 h of 2 h: level %d, active %v", v, f.s.TransitionActive())
	}
}

// Stop ends the fade: no step or output afterwards.
func TestStop(t *testing.T) {
	f := base(t, Config{})
	f.init(0)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(200, ds(100), 0, 0))
	f.s.Stop()
	calls := f.calls
	f.clk.Advance(time.Minute)
	if f.calls != calls || f.s.TransitionActive() {
		t.Error("fade ran after Stop")
	}
}

// Only the confirmation of what was sent is an echo: a wall switch returning to that
// level later is a real change (review 2026-12-16).
func TestReportAfterSentIsRealChange(t *testing.T) {
	f := base(t, Config{Lighting: true})
	f.init(10)
	f.mustInvoke(lc.CommandMoveToLevel, mtl(100, ds(0), 0, 0))
	for _, v := range []uint8{50, 100} {
		if err := f.s.Report(v); err != nil {
			t.Fatal(err)
		}
		if !f.levelIs(v) {
			t.Fatalf("after Report(%d): %v", v, f.s.CurrentLevel())
		}
	}
	// The echo first, then the wall switch.
	f.mustInvoke(lc.CommandMoveToLevel, mtl(200, ds(0), 0, 0))
	for _, v := range []uint8{200, 50, 200} {
		_ = f.s.Report(v)
		if !f.levelIs(v) {
			t.Fatalf("after Report(%d): %v", v, f.s.CurrentLevel())
		}
	}
}

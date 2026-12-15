package switchcluster

// Ports of connectedhomeip src/app/clusters/switch-server/tests/TestSwitchCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests), and the
// event sequences TC_SWTCH.py (src/python_testing) expects from the button simulator
// (examples/all-clusters-app/linux/ButtonEventsSimulator.cpp).

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	sw "github.com/Domktorymysli/vclu-loom/clusters/switchcluster"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const (
	ls  = sw.FeatureLatchingSwitch
	ms  = sw.FeatureMomentarySwitch
	msr = sw.FeatureMomentarySwitchRelease
	msl = sw.FeatureMomentarySwitchLongPress
	msm = sw.FeatureMomentarySwitchMultiPress
	as  = sw.FeatureActionSwitch
)

func newServer(t *testing.T, cfg Config) (*Server, *im.EventStore) {
	t.Helper()
	env, _, _ := et.Env(nil)
	ev, err := im.NewEventStore(im.EventStoreConfig{Clock: clock.NewFake(time.Unix(0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	env.Events = ev
	s, err := New(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, ev
}

// :63 AttributeTest, :109 ReadAttributeTest.
func TestCHIPAttributes(t *testing.T) {
	s, _ := newServer(t, Config{NumberOfPositions: 2})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1}) {
		t.Errorf("no features: %v", got)
	}
	s, _ = newServer(t, Config{Features: msm, NumberOfPositions: 2, MultiPressMax: 2})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2}) {
		t.Errorf("MSM: %v", got)
	}
	for a, want := range map[sw.AttributeID]uint64{sw.AttributeNumberOfPositions: 2, sw.AttributeCurrentPosition: 0, sw.AttributeMultiPressMax: 2} {
		if v, _, err := et.ReadUint(s, uint32(a)); err != nil || v != want {
			t.Errorf("%#x: %d %v", a, v, err)
		}
	}
	env, _, _ := et.Env(nil)
	if _, err := New(env, Config{Features: msm, MultiPressMax: 1}); err == nil {
		t.Error("MultiPressMax 1 accepted")
	}
	if _, err := New(env, Config{NumberOfPositions: 1}); err == nil {
		t.Error("one position accepted")
	}
}

// :146 CurrentPosition.
func TestCHIPCurrentPosition(t *testing.T) {
	s, _ := newServer(t, Config{NumberOfPositions: 4})
	for p := uint8(0); p < 4; p++ {
		if err := s.SetCurrentPosition(p); err != nil || s.CurrentPosition() != p {
			t.Errorf("position %d: %v", p, err)
		}
	}
	if err := s.SetCurrentPosition(4); err == nil {
		t.Error("position 4 of 4 accepted")
	}
}

// :183 Events: each event only with its feature and a valid position.
func TestCHIPEvents(t *testing.T) {
	s, _ := newServer(t, Config{Features: ls, NumberOfPositions: 2})
	if _, ok := s.OnSwitchLatch(0); !ok {
		t.Error("latch with LS")
	}
	if _, ok := s.OnSwitchLatch(2); ok {
		t.Error("latch to position 2 of 2")
	}
	all := ms | msr | msl | msm
	s, _ = newServer(t, Config{Features: all, NumberOfPositions: 2, MultiPressMax: 2})
	if _, ok := s.OnSwitchLatch(0); ok {
		t.Error("latch without LS")
	}
	s, _ = newServer(t, Config{Features: all, NumberOfPositions: 4, MultiPressMax: 2})
	latch, _ := newServer(t, Config{Features: ls, NumberOfPositions: 4, MultiPressMax: 2})
	for _, c := range []struct {
		name string
		f    func(*Server, uint8) (uint64, bool)
		pos  uint8
	}{
		{"InitialPress", (*Server).OnInitialPress, 0},
		{"LongPress", (*Server).OnLongPress, 1},
		{"ShortRelease", (*Server).OnShortRelease, 1},
		{"LongRelease", (*Server).OnLongRelease, 1},
		{"MultiPressOngoing", func(s *Server, p uint8) (uint64, bool) { return s.OnMultiPressOngoing(p, 1) }, 2},
		{"MultiPressComplete", func(s *Server, p uint8) (uint64, bool) { return s.OnMultiPressComplete(p, 1) }, 3},
	} {
		if _, ok := c.f(s, c.pos); !ok {
			t.Errorf("%s with the momentary features", c.name)
		}
		if _, ok := c.f(latch, c.pos); ok {
			t.Errorf("%s on a latching switch", c.name)
		}
		if _, ok := c.f(s, c.pos+4); ok {
			t.Errorf("%s at position %d of 4", c.name, c.pos+4)
		}
	}
}

// names lists the recorded events as "Name(position[,count])".
func names(t *testing.T, ev *im.EventStore) []string {
	var out []string
	for _, r := range ev.Since(0, nil) {
		rd := tlv.NewReader(r.Data)
		_ = rd.Next()
		var vals []uint64
		if rd.Enter() == nil {
			for rd.Next() == nil && rd.Kind() != tlv.KindEnd {
				v, _ := rd.Uint()
				vals = append(vals, v)
			}
		}
		name := sw.Events[slices.IndexFunc(sw.Events, func(e sw.EventMeta) bool { return uint32(e.ID) == r.Path.Event })].Name
		out = append(out, fmt.Sprint(name, vals))
	}
	return out
}

// TC_SWTCH_2_5 steps 4a-5b (MS, MSR, MSL, MSM; not AS): InitialPress, ShortRelease, then
// InitialPress, MultiPressOngoing(2), ShortRelease, and MultiPressComplete with the count.
func TestClickSequence(t *testing.T) {
	s, ev := newServer(t, Config{Features: ms | msr | msl | msm, MultiPressMax: 2})
	if err := s.Click(2); err != nil {
		t.Fatal(err)
	}
	want := []string{"InitialPress[1]", "ShortRelease[1]", "InitialPress[1]", "MultiPressOngoing[1 2]", "ShortRelease[1]", "MultiPressComplete[1 2]"}
	if got := names(t, ev); !slices.Equal(got, want) || s.CurrentPosition() != 0 {
		t.Errorf("Click(2): %v, position %d", got, s.CurrentPosition())
	}
	s, ev = newServer(t, Config{Features: ms | msr | msl | msm, MultiPressMax: 2})
	_ = s.Click(3) // past MultiPressMax
	if got := names(t, ev); got[len(got)-1] != "MultiPressComplete[1 0]" || slices.Contains(got, "MultiPressOngoing[1 3]") {
		t.Errorf("Click(3): %v", got)
	}
}

// TC_SWTCH_2_5 step 9a and the simulator's long press: InitialPress, LongPress, LongRelease.
func TestLongPressSequence(t *testing.T) {
	s, ev := newServer(t, Config{Features: ms | msr | msl | msm, MultiPressMax: 2})
	_ = s.LongPress()
	if got := names(t, ev); !slices.Equal(got, []string{"InitialPress[1]", "LongPress[1]", "LongRelease[1]"}) {
		t.Errorf("LongPress: %v", got)
	}
	s, ev = newServer(t, Config{Features: ms | msr})
	_ = s.LongPress()
	if got := names(t, ev); !slices.Equal(got, []string{"InitialPress[1]", "ShortRelease[1]"}) {
		t.Errorf("LongPress without MSL: %v", got)
	}
}

// TC_SWTCH_2_6 (AS): one InitialPress, no ShortRelease or MultiPressOngoing, then the count (0 past the max).
func TestActionSwitchSequence(t *testing.T) {
	s, ev := newServer(t, Config{Features: ms | msm | as, MultiPressMax: 2})
	_ = s.Click(2)
	_ = s.Click(3)
	want := []string{"InitialPress[1]", "MultiPressComplete[1 2]", "InitialPress[1]", "MultiPressComplete[1 0]"}
	if got := names(t, ev); !slices.Equal(got, want) {
		t.Errorf("AS: %v", got)
	}
}

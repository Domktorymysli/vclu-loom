package booleanstate

// Ports of connectedhomeip src/app/clusters/boolean-state-server/tests/TestBooleanStateCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests).

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	bs "github.com/Domktorymysli/vclu-loom/clusters/booleanstate"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func newServer(t *testing.T) (*Server, *im.EventStore, *et.Recorder) {
	env, _, rec := et.Env(nil)
	ev, err := im.NewEventStore(im.EventStoreConfig{Clock: clock.NewFake(time.Unix(0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	env.Events = ev
	return New(env, Config{}), ev, rec
}

// :59 AttributeTest, :67 ReadAttributeTest. FeatureMap 0: the ChangeEvent feature is newer than 1.4.2.
func TestCHIPAttributes(t *testing.T) {
	s, _, _ := newServer(t)
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0}) {
		t.Errorf("attributes %v", got)
	}
	if v, err := et.ReadBool(s, 0); err != nil || v {
		t.Errorf("StateValue %v %v", v, err)
	}
	if s.Info().Revision != 1 || s.Info().FeatureMap != 0 || len(s.Info().Events) != 1 {
		t.Errorf("revision %d, features %#x, events %v", s.Info().Revision, s.Info().FeatureMap, s.Info().Events)
	}
}

// :82 StateValue, :143 NoEventWhenValueUnchanged.
func TestCHIPStateValue(t *testing.T) {
	s, ev, _ := newServer(t)
	for i, step := range []struct{ v, event bool }{{false, false}, {true, true}, {true, false}, {false, true}} {
		_, logged := s.SetStateValue(step.v)
		if s.StateValue() != step.v || logged != step.event {
			t.Errorf("step %d: value %v, event %v", i, s.StateValue(), logged)
		}
	}
	if n := len(ev.Since(0, nil)); n != 2 {
		t.Errorf("%d events", n)
	}
}

// :109 EventGeneratedOnStateChange.
func TestCHIPEventOnChange(t *testing.T) {
	s, ev, rec := newServer(t)
	check := func(want bool) {
		t.Helper()
		num, ok := s.SetStateValue(want)
		recs := ev.Since(num, nil)
		if !ok || len(recs) != 1 || recs[0].Number != num ||
			recs[0].Path != (im.ConcreteEventPath{Endpoint: 1, Cluster: bs.ID, Event: uint32(bs.EventStateChange)}) {
			t.Fatalf("event %v %+v", ok, recs)
		}
		var e bs.StateChangeEvent
		r := tlv.NewReader(recs[0].Data)
		if r.Next() != nil || e.DecodeTLV(r) != nil || e.StateValue != want {
			t.Errorf("StateValue %v", e.StateValue)
		}
	}
	check(true)
	check(false)
	if !rec.Dirty(bs.ID, 0) {
		t.Error("StateValue not reported")
	}
}

func TestReport(t *testing.T) {
	s, ev, _ := newServer(t)
	if err := s.Report(true); err != nil || !s.StateValue() || len(ev.Since(0, nil)) != 1 {
		t.Errorf("Report: %v %v", err, s.StateValue())
	}
}

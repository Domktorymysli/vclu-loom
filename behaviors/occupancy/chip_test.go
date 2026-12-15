package occupancy

// Ports of connectedhomeip src/app/clusters/occupancy-sensor-server/tests/
// TestOccupancySensingCluster.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests): the cases without HoldTime.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	occ "github.com/Domktorymysli/vclu-loom/clusters/occupancysensing"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func newServer(t *testing.T, f occ.Feature) (*Server, *im.EventStore) {
	env, _, _ := et.Env(nil)
	ev, err := im.NewEventStore(im.EventStoreConfig{Clock: clock.NewFake(time.Unix(0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	env.Events = ev
	return New(env, Config{Features: f}), ev
}

func read(t *testing.T, s *Server, a occ.AttributeID) uint64 {
	t.Helper()
	v, _, err := et.ReadUint(s, uint32(a))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// :91 TestReadClusterRevision, :103 TestReadFeatureMap, :542 TestAttributeListMandatoryOnly.
func TestCHIPMetadata(t *testing.T) {
	s, _ := newServer(t, occ.FeaturePassiveInfrared|occ.FeatureUltrasonic)
	if s.Info().Revision != occ.Revision || s.Info().FeatureMap != 0x6 {
		t.Errorf("revision %d, features %#x", s.Info().Revision, s.Info().FeatureMap)
	}
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2}) {
		t.Errorf("attributes %v", got)
	}
	if _, err := et.Read(s, uint32(occ.AttributeHoldTime)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("HoldTime: %v", err)
	}
}

// :288 TestOccupancySensorTypeAttributesFromFeatures: the spec's mapping table, all eight rows.
func TestCHIPSensorTypeFromFeatures(t *testing.T) {
	const pir, us, phy = occ.FeaturePassiveInfrared, occ.FeatureUltrasonic, occ.FeaturePhysicalContact
	B := occ.OccupancySensorTypeBitmapPIR
	U := occ.OccupancySensorTypeBitmapUltrasonic
	P := occ.OccupancySensorTypeBitmapPhysicalContact
	for _, c := range []struct {
		f    occ.Feature
		bits occ.OccupancySensorTypeBitmap
		typ  occ.OccupancySensorTypeEnum
	}{
		{0, 0, occ.OccupancySensorTypePIR},
		{pir, B, occ.OccupancySensorTypePIR},
		{us, U, occ.OccupancySensorTypeUltrasonic},
		{pir | us, B | U, occ.OccupancySensorTypePIRAndUltrasonic},
		{phy, P, occ.OccupancySensorTypePhysicalContact},
		{pir | phy, B | P, occ.OccupancySensorTypePIR},
		{us | phy, U | P, occ.OccupancySensorTypeUltrasonic},
		{pir | us | phy, B | U | P, occ.OccupancySensorTypePIRAndUltrasonic},
	} {
		if SensorTypeBitmap(c.f) != c.bits || SensorType(c.f) != c.typ {
			t.Errorf("features %#x: bitmap %#x type %d", c.f, SensorTypeBitmap(c.f), SensorType(c.f))
		}
		if c.f == 0 {
			continue
		}
		s, _ := newServer(t, c.f)
		if read(t, s, occ.AttributeOccupancySensorTypeBitmap) != uint64(c.bits) || read(t, s, occ.AttributeOccupancySensorType) != uint64(c.typ) {
			t.Errorf("features %#x read back differently", c.f)
		}
	}
	if s, _ := newServer(t, 0); s.Info().FeatureMap == 0 {
		t.Error("no feature: O.a+ needs one")
	}
}

// :659 TestSetOccupancy, :686 TestOccupancyChangedEvent.
func TestCHIPSetOccupancy(t *testing.T) {
	s, ev := newServer(t, occ.FeaturePassiveInfrared)
	if read(t, s, occ.AttributeOccupancy) != 0 || s.Occupied() {
		t.Fatal("not unoccupied at start")
	}
	for i, want := range []bool{true, false} {
		s.SetOccupancy(want)
		if s.Occupied() != want || (read(t, s, occ.AttributeOccupancy) == 1) != want {
			t.Errorf("step %d: occupancy", i)
		}
		recs := ev.Since(0, nil)
		if len(recs) != i+1 {
			t.Fatalf("%d events", len(recs))
		}
		var e occ.OccupancyChangedEvent
		r := tlv.NewReader(recs[i].Data)
		if r.Next() != nil || e.DecodeTLV(r) != nil || (e.Occupancy == occ.OccupancyOccupied) != want {
			t.Errorf("event %d: %+v", i, e)
		}
	}
	s.SetOccupancy(false)
	if len(ev.Since(0, nil)) != 2 {
		t.Error("event for an unchanged value")
	}
	if err := s.Report(true); err != nil || !s.Occupied() {
		t.Errorf("Report: %v", err)
	}
}

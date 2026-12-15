package measurement

// Ports of connectedhomeip src/app/clusters/temperature-measurement-server/tests/
// TestTemperatureMeasurementCluster.cpp and relative-humidity-measurement-server/tests/
// TestRelativeHumidityMeasurementCluster.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests).

import (
	"errors"
	"testing"

	rh "github.com/Domktorymysli/vclu-loom/clusters/relativehumiditymeasurement"
	tm "github.com/Domktorymysli/vclu-loom/clusters/temperaturemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func n(v int32) dm.Nullable[int32] { return dm.NonNull(v) }

var null = dm.Null[int32]()

func temp(t *testing.T, cfg Config) *Server {
	t.Helper()
	env, _, _ := et.Env(nil)
	s, err := NewTemperature(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hum(t *testing.T, cfg Config) *Server {
	t.Helper()
	env, _, _ := et.Env(nil)
	s, err := NewHumidity(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func set(t *testing.T, s *Server, v dm.Nullable[int32], want error) {
	t.Helper()
	if err := s.SetMeasuredValue(v); !errors.Is(err, want) {
		t.Errorf("SetMeasuredValue(%v): %v, want %v", v, err, want)
	} else if err == nil && s.MeasuredValue() != v {
		t.Errorf("MeasuredValue %v after setting %v", s.MeasuredValue(), v)
	}
}

func setRange(t *testing.T, s *Server, lo, hi dm.Nullable[int32], want error) {
	t.Helper()
	if err := s.SetRange(lo, hi); !errors.Is(err, want) {
		t.Errorf("SetRange(%v, %v): %v, want %v", lo, hi, err, want)
	} else if err == nil && (s.MinMeasuredValue() != lo || s.MaxMeasuredValue() != hi) {
		t.Errorf("range %v..%v after setting %v..%v", s.MinMeasuredValue(), s.MaxMeasuredValue(), lo, hi)
	}
}

// TestTemperatureMeasurementCluster.cpp:65 AttributeTest, :103 ReadAttributeTest (null at start, signed values).
func TestCHIPTemperatureAttributes(t *testing.T) {
	s := temp(t, Config{})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2}) {
		t.Errorf("mandatory: %v", got)
	}
	for _, a := range []uint32{0, 1, 2} {
		r, err := et.Read(s, a)
		if err != nil || r.Kind() != tlv.KindNull {
			t.Errorf("attribute %d: %v %v", a, r, err)
		}
	}
	if _, err := et.Read(s, uint32(tm.AttributeTolerance)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("Tolerance without the option: %v", err)
	}
	s = temp(t, Config{Tolerance: dm.Some[uint16](10), Min: n(-500)})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2, 3}) {
		t.Errorf("with Tolerance: %v", got)
	}
	r, _ := et.Read(s, uint32(tm.AttributeMinMeasuredValue))
	if v, err := r.Int(); err != nil || v != -500 {
		t.Errorf("MinMeasuredValue %d %v", v, err)
	}
	if s.Info().Revision != 4 || s.Info().FeatureMap != 0 {
		t.Errorf("revision %d, features %#x", s.Info().Revision, s.Info().FeatureMap)
	}
}

// TestTemperatureMeasurementCluster.cpp:135 MeasuredValue.
func TestCHIPTemperatureMeasuredValue(t *testing.T) {
	s := temp(t, Config{Min: n(1), Max: n(3)})
	set(t, s, n(0), im.ConstraintError)
	set(t, s, n(1), nil)
	set(t, s, n(2), nil)
	set(t, s, n(3), nil)
	set(t, s, n(4), im.ConstraintError)
	set(t, s, null, nil)

	setRange(t, s, null, null, nil)
	set(t, s, n(0), nil)
	set(t, s, n(4), nil)
	set(t, s, n(32766), nil)
	set(t, s, n(-27316), nil)

	setRange(t, s, n(1), null, nil)
	set(t, s, n(0), im.ConstraintError)
	set(t, s, n(32766), nil)

	setRange(t, s, null, n(3), nil)
	set(t, s, n(4), im.ConstraintError)
	set(t, s, n(-27316), nil)
}

// TestTemperatureMeasurementCluster.cpp:212 MeasuredValueRange.
func TestCHIPTemperatureRange(t *testing.T) {
	s := temp(t, Config{})
	setRange(t, s, n(-27315), n(-27314), nil)
	setRange(t, s, n(32766), n(32767), nil)
	if err := s.SetRange(n(-27316), n(32767)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("min -27316: %v", err)
	}
	if err := s.SetRange(n(32767), n(32767)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("min 32767: %v", err)
	}
	if err := s.SetRange(n(32766), n(32766)); !errors.Is(err, im.ConstraintError) {
		t.Errorf("max = min: %v", err)
	}
	setRange(t, s, null, null, nil)
	setRange(t, s, n(32766), null, nil)
	setRange(t, s, null, n(32766), nil)
}

// TestRelativeHumidityMeasurementCluster.cpp:64 AttributeListTest, :106 ReadAttributeTest, :244 ToleranceBoundary.
func TestCHIPHumidityAttributes(t *testing.T) {
	s := hum(t, Config{})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2}) {
		t.Errorf("mandatory: %v", got)
	}
	s = hum(t, Config{Tolerance: dm.Some[uint16](2048)})
	if v, _, err := et.ReadUint(s, uint32(rh.AttributeTolerance)); err != nil || v != 2048 {
		t.Errorf("Tolerance %d %v", v, err)
	}
	env, _, _ := et.Env(nil)
	if _, err := NewHumidity(env, Config{Tolerance: dm.Some[uint16](2049)}); err == nil {
		t.Error("Tolerance 2049 accepted")
	}
	if s.Info().Revision != 3 {
		t.Errorf("revision %d", s.Info().Revision)
	}
}

// TestRelativeHumidityMeasurementCluster.cpp:137 MeasuredValue, :258 MeasuredValueRespectsConfiguredRange.
func TestCHIPHumidityMeasuredValue(t *testing.T) {
	s := hum(t, Config{Min: n(100), Max: n(9000)})
	set(t, s, n(100), nil)
	set(t, s, n(5000), nil)
	set(t, s, n(9000), nil)
	set(t, s, n(99), im.ConstraintError)
	set(t, s, n(9001), im.ConstraintError)
	set(t, s, n(10001), im.ConstraintError)
	set(t, s, null, nil)

	s = hum(t, Config{Min: n(1000), Max: n(2000)})
	set(t, s, n(999), im.ConstraintError)
	set(t, s, n(1000), nil)
	set(t, s, n(2000), nil)
	set(t, s, n(2001), im.ConstraintError)
}

// TestRelativeHumidityMeasurementCluster.cpp:172 ConfigValues, :204 MeasuredValueWithPartialRange.
func TestCHIPHumidityRange(t *testing.T) {
	s := hum(t, Config{Min: n(0), Max: n(10000)})
	if s.MinMeasuredValue() != n(0) || s.MaxMeasuredValue() != n(10000) {
		t.Error("0..10000")
	}
	hum(t, Config{Min: n(9999), Max: n(10000)})
	env, _, _ := et.Env(nil)
	if _, err := NewHumidity(env, Config{Min: n(10000)}); err == nil {
		t.Error("min 10000 accepted")
	}
	if _, err := NewHumidity(env, Config{Max: n(10001)}); err == nil {
		t.Error("max 10001 accepted")
	}

	s = hum(t, Config{Min: n(500)})
	set(t, s, n(499), im.ConstraintError)
	set(t, s, n(500), nil)
	set(t, s, n(10000), nil)
	set(t, s, n(10001), im.ConstraintError)
	s = hum(t, Config{Max: n(3000)})
	set(t, s, n(3000), nil)
	set(t, s, n(3001), im.ConstraintError)
	set(t, s, n(0), nil)

	r, _ := et.Read(s, uint32(rh.AttributeMaxMeasuredValue))
	if r.Kind() != tlv.KindUint {
		t.Errorf("humidity is unsigned: kind %v", r.Kind())
	}
}

// A change is reported once; the same value again is not (CHIP SetAttributeValue).
func TestReportedOnChange(t *testing.T) {
	env, _, rec := et.Env(nil)
	s, _ := NewTemperature(env, Config{})
	if err := s.Report(2150); err != nil || s.MeasuredValue() != n(2150) || !rec.Dirty(tm.ID, 0) {
		t.Fatalf("Report: %v %v %v", err, s.MeasuredValue(), rec.Changes)
	}
	rec.Clear()
	_ = s.Report(2150)
	_ = s.Report(99999) // out of range: dropped
	if len(rec.Changes) != 0 || s.MeasuredValue() != n(2150) {
		t.Errorf("unchanged or invalid value changed something: %v", rec.Changes)
	}
	if err := s.ReportUnknown(); err != nil || !s.MeasuredValue().IsNull() {
		t.Errorf("ReportUnknown: %v", err)
	}
}

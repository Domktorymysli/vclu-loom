package measurement

// Ports of connectedhomeip src/app/clusters/illuminance-measurement-server/tests/
// TestIlluminanceMeasurementCluster.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests), then our own cases for the lux
// conversion (2.2.5.1) and the reports.

import (
	"errors"
	"math"
	"testing"

	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func ill(t *testing.T, cfg Config) *Server {
	t.Helper()
	env, _, _ := et.Env(nil)
	s, err := NewIlluminance(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lst(v il.LightSensorTypeEnum) dm.Optional[dm.Nullable[il.LightSensorTypeEnum]] {
	return dm.Some(dm.NonNull(v))
}

// TestIlluminanceMeasurementCluster.cpp:65 AttributeTest: the mandatory attributes, plus
// Tolerance and LightSensorType when enabled.
func TestCHIPIlluminanceAttributeList(t *testing.T) {
	s := ill(t, Config{})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2}) {
		t.Errorf("mandatory: %v", got)
	}
	s = ill(t, Config{Tolerance: dm.Some[uint16](0), LightSensorType: dm.Some(dm.Null[il.LightSensorTypeEnum]())})
	if got := et.AttributeIDs(s); !et.SameSet(got, []uint32{0, 1, 2, 3, 4}) {
		t.Errorf("with the optional attributes: %v", got)
	}
}

// TestIlluminanceMeasurementCluster.cpp:104 ReadAttributeTest: ClusterRevision, FeatureMap
// and the attributes read (null by default; Tolerance and LightSensorType when enabled).
func TestCHIPIlluminanceReadAttributes(t *testing.T) {
	s := ill(t, Config{})
	if s.Info().Revision != 3 || s.Info().FeatureMap != 0 || s.Info().ID != 0x0400 {
		t.Errorf("cluster %#x revision %d, features %#x", s.Info().ID, s.Info().Revision, s.Info().FeatureMap)
	}
	for _, a := range []uint32{0, 1, 2} {
		if r, err := et.Read(s, a); err != nil || r.Kind() != tlv.KindNull {
			t.Errorf("attribute %d: %v %v", a, r, err)
		}
	}
	for _, a := range []uint32{3, 4} {
		if _, err := et.Read(s, a); !errors.Is(err, im.UnsupportedAttribute) {
			t.Errorf("attribute %d without the option: %v", a, err)
		}
	}
	s = ill(t, Config{Tolerance: dm.Some[uint16](5), LightSensorType: dm.Some(dm.Null[il.LightSensorTypeEnum]())})
	r, err := et.Read(s, uint32(il.AttributeTolerance))
	if v, _ := r.Uint(); err != nil || v != 5 {
		t.Errorf("Tolerance %v %v", r, err)
	}
	if r, err := et.Read(s, uint32(il.AttributeLightSensorType)); err != nil || r.Kind() != tlv.KindNull {
		t.Errorf("LightSensorType %v %v", r, err)
	}
}

// TestIlluminanceMeasurementCluster.cpp:140 MeasuredValue: 0 (too low to measure) always,
// otherwise within the range; null always.
func TestCHIPIlluminanceMeasuredValue(t *testing.T) {
	s := ill(t, Config{Min: n(1), Max: n(3)})
	set(t, s, n(0), nil)
	set(t, s, n(1), nil)
	set(t, s, n(2), nil)
	set(t, s, n(3), nil)
	set(t, s, n(4), im.ConstraintError)
	set(t, s, null, nil)

	setRange(t, s, null, null, nil)
	set(t, s, n(4), nil)
	// :187 and :197 set 65535 with no maximum: CHIP accepts it; 2.2.5.1 ends the range at
	// 0xFFFE, and a nullable uint16 loses its top value to null (Core 7.18), so we refuse it.
	set(t, s, n(65535), im.ConstraintError)
	set(t, s, n(MaxIlluminance), nil)

	setRange(t, s, n(2), null, nil)
	set(t, s, n(1), im.ConstraintError)
	set(t, s, n(0), nil)
	set(t, s, n(65535), im.ConstraintError)

	setRange(t, s, null, n(3), nil)
	set(t, s, n(4), im.ConstraintError)
	set(t, s, n(1), nil)
}

// TestIlluminanceMeasurementCluster.cpp:213 MeasuredValueRange: Min 1..65533, Max at least Min+1.
func TestCHIPIlluminanceMeasuredValueRange(t *testing.T) {
	s := ill(t, Config{})
	setRange(t, s, n(1), n(2), nil)
	setRange(t, s, n(65533), n(65534), nil)
	setRange(t, s, n(0), n(65534), im.ConstraintError)
	setRange(t, s, n(65534), n(65534), im.ConstraintError)
	setRange(t, s, n(65533), n(65533), im.ConstraintError)
	setRange(t, s, null, null, nil)
	setRange(t, s, n(65533), null, nil)
	setRange(t, s, null, n(65533), nil)
}

// 2.2.5.3: MaxMeasuredValue is at most 0xFFFE, a nullable uint16 (Core 7.18); CHIP and
// matter.js check only its lower bound.
func TestIlluminanceMaxBound(t *testing.T) {
	s := ill(t, Config{})
	setRange(t, s, null, n(MaxIlluminance), nil)
	setRange(t, s, null, n(65535), im.ConstraintError)
	setRange(t, s, null, n(1), im.ConstraintError) // below the lowest Min + 1
	env, _, _ := et.Env(nil)
	if _, err := NewIlluminance(env, Config{Max: n(65535)}); err == nil {
		t.Error("New accepted MaxMeasuredValue 65535")
	}
}

// Configuration errors are errors, not panics (CHIP VerifyOrDie).
func TestIlluminanceConfigErrors(t *testing.T) {
	env := func() *endpoint.Env { e, _, _ := et.Env(nil); return e }
	for name, cfg := range map[string]Config{
		"Min 0":                 {Min: n(0)},
		"Min 0xFFFE":            {Min: n(0xFFFE)},
		"Max not above Min":     {Min: n(100), Max: n(100)},
		"Tolerance over 2048":   {Tolerance: dm.Some[uint16](2049)},
		"LightSensorType 2":     {LightSensorType: lst(2)},
		"LightSensorType value": {LightSensorType: dm.Some(dm.NonNull[il.LightSensorTypeEnum](0xFE))},
	} {
		if _, err := NewIlluminance(env(), cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewTemperature(env(), Config{LightSensorType: lst(il.LightSensorTypeCMOS)}); err == nil {
		t.Error("LightSensorType on a temperature server")
	}
	s := ill(t, Config{LightSensorType: lst(il.LightSensorTypeCMOS), Tolerance: dm.Some[uint16](2048)})
	r, _ := et.Read(s, uint32(il.AttributeLightSensorType))
	if v, err := r.Uint(); err != nil || v != uint64(il.LightSensorTypeCMOS) {
		t.Errorf("LightSensorType %d %v", v, err)
	}
	if v, ok := s.LightSensorType(); !ok || v != dm.NonNull(il.LightSensorTypeCMOS) {
		t.Errorf("LightSensorType() %v %v", v, ok)
	}
}

// 2.2.5.1: MeasuredValue = 10000*log10(lux)+1, 1 lx to 3.576 Mlx; 0 too low to measure.
func TestLuxValue(t *testing.T) {
	for _, c := range []struct {
		lux  float64
		want uint16
	}{
		{0, 0},
		{0.5, 0},       // below 1 lx: too low to measure
		{0.9999999, 0}, // just below 1 lx
		{0.9999, 0},    // would round to 1, but under the formula's 1 lx: too low to measure
		{1, 1},
		{1.0001, 1},                    // 10000*log10(1.0001) = 0.43: rounds down
		{1.00012, 2},                   // 0.52: rounds up
		{10, 10001},                    // a decade is 10000
		{100, 20001},                   // living room
		{1000, 30001},                  // overcast day
		{100000, 50001},                // direct sun
		{3.5752e6, MaxIlluminance},     // 0xFFFE exactly (65534.003)
		{3.5749e6, MaxIlluminance},     // 65533.64 rounds up
		{3.5747e6, MaxIlluminance - 1}, // 65533.40
		{MaxLux, MaxIlluminance},
		{3.6e6, MaxIlluminance}, // above the range: clamped
		{1e12, MaxIlluminance},
		{math.MaxFloat64, MaxIlluminance},
	} {
		got, err := LuxValue(c.lux)
		if err != nil || got != c.want {
			t.Errorf("LuxValue(%g) = %d, %v; want %d", c.lux, got, err, c.want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1, -0.001} {
		if _, err := LuxValue(bad); !errors.Is(err, ErrLux) {
			t.Errorf("LuxValue(%g): %v", bad, err)
		}
	}
	// Lux is the inverse, within the rounding of one step (0.023 %).
	for _, lux := range []float64{1, 7.5, 320, 12345, 1e6} {
		v, _ := LuxValue(lux)
		if back := Lux(v); math.Abs(back-lux)/lux > 0.00012 {
			t.Errorf("Lux(LuxValue(%g)) = %g", lux, back)
		}
	}
	if Lux(0) != 0 || Lux(1) != 1 || math.Abs(Lux(10001)-10) > 1e-9 {
		t.Errorf("Lux: %g %g %g", Lux(0), Lux(1), Lux(10001))
	}
}

// Every MeasuredValue 1..0xFFFE survives Lux and back: no value is lost to rounding.
func TestLuxRoundTripAll(t *testing.T) {
	for v := uint16(1); v <= MaxIlluminance; v++ {
		got, err := LuxValue(Lux(v))
		if err != nil || got != v {
			t.Fatalf("LuxValue(Lux(%d)) = %d, %v", v, got, err)
		}
	}
}

// ReportLux converts, saturates at MaxMeasuredValue, reports 0 below MinMeasuredValue,
// and refuses non-numbers synchronously; ReportRaw and ReportUnknown as the other kinds.
func TestIlluminanceReports(t *testing.T) {
	env, _, rec := et.Env(nil)
	s, err := NewIlluminance(env, Config{Min: n(10001), Max: n(50001)}) // 10 lx .. 100 klx
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, want dm.Nullable[int32]) {
		t.Helper()
		if s.MeasuredValue() != want {
			t.Errorf("%s: MeasuredValue %v, want %v", what, s.MeasuredValue(), want)
		}
	}
	_ = s.ReportLux(100)
	check("100 lx", n(20001))
	_ = s.ReportLux(1e6)
	check("1 Mlx over the maximum", n(50001))
	_ = s.ReportLux(5)
	check("5 lx under the minimum", n(0))
	_ = s.ReportLux(0)
	check("0 lx", n(0))
	if err := s.ReportLux(math.NaN()); !errors.Is(err, ErrLux) {
		t.Errorf("NaN: %v", err)
	}
	if err := s.ReportLux(-3); !errors.Is(err, ErrLux) {
		t.Errorf("negative: %v", err)
	}
	check("after refused values", n(0))
	_ = s.ReportRaw(30001)
	check("raw", n(30001))
	_ = s.ReportRaw(60000) // over MaxMeasuredValue: logged and dropped
	check("raw out of range", n(30001))
	_ = s.ReportRaw(0)
	check("raw 0", n(0))
	_ = s.ReportUnknown()
	check("unknown", null)
	_ = s.ReportUnknown()
	got := 0
	for _, c := range rec.Changes {
		if c.Cluster == il.ID && c.Attribute == attrMeasured && !c.Quiet {
			got++
		}
	}
	if got != 6 {
		t.Errorf("%d MeasuredValue changes reported, want 6 (none without a change)", got)
	}
	tmp := temp(t, Config{})
	if err := tmp.ReportLux(10); err == nil {
		t.Error("ReportLux on a temperature server")
	}
	if err := tmp.ReportRaw(10); err == nil || !tmp.MeasuredValue().IsNull() {
		t.Errorf("ReportRaw on a temperature server: %v, MeasuredValue %v", err, tmp.MeasuredValue())
	}
	if _, err := et.Read(tmp, attrLightSensorType); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("LightSensorType on temperature: %v", err)
	}
}

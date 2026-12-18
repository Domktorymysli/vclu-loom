package devices

import (
	"math"
	"testing"

	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
)

// The range in lux becomes MinMeasuredValue/MaxMeasuredValue (2.2.5.2, 2.2.5.3); raw
// values pass as they are; both at once, or a range the cluster refuses, is an error.
func TestLightSensorRange(t *testing.T) {
	for _, c := range []struct {
		name     string
		cfg      LightSensorConfig
		min, max dm.Nullable[int32]
		bad      bool
	}{
		{name: "unknown", min: dm.Null[int32](), max: dm.Null[int32]()},
		{name: "1 lx to 100 klx", cfg: LightSensorConfig{MinLux: 1, MaxLux: 1e5}, min: dm.NonNull[int32](1), max: dm.NonNull[int32](50001)},
		{name: "below 1 lx is the lowest", cfg: LightSensorConfig{MinLux: 0.01, MaxLux: 1000}, min: dm.NonNull[int32](1), max: dm.NonNull[int32](30001)},
		{name: "only a maximum", cfg: LightSensorConfig{MaxLux: 1e7}, min: dm.Null[int32](), max: dm.NonNull[int32](0xFFFE)},
		{name: "raw", cfg: LightSensorConfig{Min: dm.NonNull[int32](2), Max: dm.NonNull[int32](40000)}, min: dm.NonNull[int32](2), max: dm.NonNull[int32](40000)},
		{name: "lux and raw", cfg: LightSensorConfig{MinLux: 1, Max: dm.NonNull[int32](3)}, bad: true},
		{name: "NaN", cfg: LightSensorConfig{MaxLux: math.NaN()}, bad: true},
		{name: "NaN minimum", cfg: LightSensorConfig{MinLux: math.NaN(), MaxLux: 1000}, bad: true},
		// Ranges that collapse to one value once converted: Max must be at least Min+1.
		{name: "0.5 lx to 1.00001 lx", cfg: LightSensorConfig{MinLux: 0.5, MaxLux: 1.00001}, bad: true},
		{name: "maximum below 1 lx", cfg: LightSensorConfig{MaxLux: 0.5}, bad: true},
		{name: "1 lx to 1.0002 lx", cfg: LightSensorConfig{MinLux: 1, MaxLux: 1.0002}, min: dm.NonNull[int32](1), max: dm.NonNull[int32](2)},
		{name: "negative", cfg: LightSensorConfig{MinLux: -1}, bad: true},
		{name: "max not above min", cfg: LightSensorConfig{MinLux: 100, MaxLux: 100}, bad: true},
		{name: "raw min 0", cfg: LightSensorConfig{Min: dm.NonNull[int32](0)}, bad: true},
	} {
		env, _, _ := et.Env(nil)
		d, err := NewLightSensor(env, c.cfg)
		if c.bad {
			if err == nil {
				t.Errorf("%s: accepted", c.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if d.Illuminance.MinMeasuredValue() != c.min || d.Illuminance.MaxMeasuredValue() != c.max {
			t.Errorf("%s: %v..%v, want %v..%v", c.name, d.Illuminance.MinMeasuredValue(), d.Illuminance.MaxMeasuredValue(), c.min, c.max)
		}
	}
	env, _, _ := et.Env(nil)
	d, err := NewLightSensor(env, LightSensorConfig{Type: dm.Some(dm.NonNull(il.LightSensorTypePhotodiode)), Tolerance: dm.Some[uint16](100)})
	if err != nil || !et.SameSet(et.AttributeIDs(d.Illuminance), []uint32{0, 1, 2, 3, 4}) {
		t.Errorf("optional attributes: %v %v", err, et.AttributeIDs(d.Illuminance))
	}
	if !d.HasDeviceType(TypeLightSensor.ID) {
		t.Error("device type")
	}
}

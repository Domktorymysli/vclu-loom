package devices

import (
	"errors"

	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/measurement"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
)

// TypeLightSensor is the Light Sensor device type (LightSensor.xml).
var TypeLightSensor = endpoint.DeviceType{ID: 0x0106, Revision: 3}

// LightSensorConfig is the application side of a light sensor. The range is given in lux
// (MinLux, MaxLux; 0 is unknown) or as raw MeasuredValue units (Min, Max), not both.
type LightSensorConfig struct {
	Identify       func(active bool) error // nil: nothing to show
	MinLux, MaxLux float64
	Min, Max       dm.Nullable[int32] // 10000*log10(lux)+1; Min 1-0xFFFD, Max Min+1-0xFFFE
	Tolerance      dm.Optional[uint16]
	Type           dm.Optional[dm.Nullable[il.LightSensorTypeEnum]] // LightSensorType: photodiode, CMOS
}

// LightSensor is a Light Sensor (0x0106): Identify and Illuminance Measurement. Report
// readings with Illuminance.ReportLux (or ReportRaw, ReportUnknown).
type LightSensor struct {
	*endpoint.Endpoint
	Identify    *identify.Server
	Illuminance *measurement.Server
}

// NewLightSensor builds a Light Sensor; an invalid range is an error.
func NewLightSensor(env *endpoint.Env, cfg LightSensorConfig) (*LightSensor, error) {
	mcfg := measurement.Config{Min: cfg.Min, Max: cfg.Max, Tolerance: cfg.Tolerance, LightSensorType: cfg.Type}
	if cfg.MinLux != 0 || cfg.MaxLux != 0 {
		if !cfg.Min.IsNull() || !cfg.Max.IsNull() {
			return nil, errors.New("devices: light sensor range in lux and in raw units")
		}
		var err error
		if mcfg.Min, err = luxBound(cfg.MinLux); err != nil {
			return nil, err
		}
		if mcfg.Max, err = luxBound(cfg.MaxLux); err != nil {
			return nil, err
		}
	}
	d := &LightSensor{Identify: identify.New(env, identify.Config{Type: idc.IdentifyTypeNone, Output: cfg.Identify})}
	var err error
	if d.Illuminance, err = measurement.NewIlluminance(env, mcfg); err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeLightSensor}, d.Identify, d.Illuminance)
	return d, nil
}

// luxBound converts a range end: 0 is unknown (null), below 1 lx is the lowest value (1).
func luxBound(lux float64) (dm.Nullable[int32], error) {
	if lux == 0 {
		return dm.Null[int32](), nil
	}
	v, err := measurement.LuxValue(lux)
	if err != nil {
		return dm.Null[int32](), err
	}
	return dm.NonNull(int32(max(v, 1))), nil
}

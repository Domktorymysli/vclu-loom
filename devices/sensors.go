package devices

import (
	"github.com/Domktorymysli/vclu-loom/behaviors/booleanstate"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/measurement"
	"github.com/Domktorymysli/vclu-loom/behaviors/occupancy"
	"github.com/Domktorymysli/vclu-loom/behaviors/switchcluster"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	occ "github.com/Domktorymysli/vclu-loom/clusters/occupancysensing"
	sw "github.com/Domktorymysli/vclu-loom/clusters/switchcluster"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
)

// SensorConfig is the application side of a sensor. Events (StateChange, OccupancyChanged,
// the switch events) go to the node's event log through the Env.
type SensorConfig struct {
	Identify func(active bool) error // nil: nothing to show
	// Min and Max of a measurement (0.01 °C or 0.01 %); null is unknown.
	Min, Max dm.Nullable[int32]
	// Occupancy sensing modalities; 0 is PIR.
	OccupancyFeatures occ.Feature
	// MultiPressMax of a Generic Switch; 0 is 2.
	MultiPressMax uint8
}

func sensorIdentify(env *endpoint.Env, cfg SensorConfig) *identify.Server {
	return identify.New(env, identify.Config{Type: idc.IdentifyTypeNone, Output: cfg.Identify})
}

// Measurement is a Temperature Sensor (0x0302) or Humidity Sensor (0x0307): Identify and
// the measurement cluster. Report the reading with Measurement.Report.
type Measurement struct {
	*endpoint.Endpoint
	Identify    *identify.Server
	Measurement *measurement.Server
}

// NewTemperatureSensor builds a Temperature Sensor (TemperatureSensor.xml); values in 0.01 °C.
func NewTemperatureSensor(env *endpoint.Env, cfg SensorConfig) (*Measurement, error) {
	return newMeasurement(env, cfg, TypeTemperatureSensor, measurement.NewTemperature)
}

// NewHumiditySensor builds a Humidity Sensor (HumiditySensor.xml); values in 0.01 %.
func NewHumiditySensor(env *endpoint.Env, cfg SensorConfig) (*Measurement, error) {
	return newMeasurement(env, cfg, TypeHumiditySensor, measurement.NewHumidity)
}

func newMeasurement(env *endpoint.Env, cfg SensorConfig, dt endpoint.DeviceType,
	build func(*endpoint.Env, measurement.Config) (*measurement.Server, error)) (*Measurement, error) {
	d := &Measurement{Identify: sensorIdentify(env, cfg)}
	var err error
	if d.Measurement, err = build(env, measurement.Config{Min: cfg.Min, Max: cfg.Max}); err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{dt}, d.Identify, d.Measurement)
	return d, nil
}

// ContactSensor is a Contact Sensor (0x0015, ContactSensor.xml): Identify and Boolean
// State. StateValue true means closed (in contact); report it with State.Report.
type ContactSensor struct {
	*endpoint.Endpoint
	Identify *identify.Server
	State    *booleanstate.Server
}

// NewContactSensor builds a Contact Sensor.
func NewContactSensor(env *endpoint.Env, cfg SensorConfig) *ContactSensor {
	d := &ContactSensor{Identify: sensorIdentify(env, cfg), State: booleanstate.New(env, booleanstate.Config{})}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeContactSensor}, d.Identify, d.State)
	return d
}

// OccupancySensor is an Occupancy Sensor (0x0107, OccupancySensor.xml): Identify and
// Occupancy Sensing. Report occupancy with Occupancy.Report.
type OccupancySensor struct {
	*endpoint.Endpoint
	Identify  *identify.Server
	Occupancy *occupancy.Server
}

// NewOccupancySensor builds an Occupancy Sensor.
func NewOccupancySensor(env *endpoint.Env, cfg SensorConfig) *OccupancySensor {
	d := &OccupancySensor{Identify: sensorIdentify(env, cfg),
		Occupancy: occupancy.New(env, occupancy.Config{Features: cfg.OccupancyFeatures})}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeOccupancySensor}, d.Identify, d.Occupancy)
	return d
}

// SwitchFeatures are those of a Generic Switch button: momentary with release, long
// press and multi-press events, not an Action Switch.
const SwitchFeatures = sw.FeatureMomentarySwitch | sw.FeatureMomentarySwitchRelease |
	sw.FeatureMomentarySwitchLongPress | sw.FeatureMomentarySwitchMultiPress

// GenericSwitch is a Generic Switch (0x000F, GenericSwitch.xml) for a push button:
// Identify and Switch with SwitchFeatures. Report a gesture with Switch.Click(n) or
// Switch.LongPress.
type GenericSwitch struct {
	*endpoint.Endpoint
	Identify *identify.Server
	Switch   *switchcluster.Server
}

// NewGenericSwitch builds a Generic Switch.
func NewGenericSwitch(env *endpoint.Env, cfg SensorConfig) (*GenericSwitch, error) {
	if cfg.MultiPressMax == 0 {
		cfg.MultiPressMax = 2
	}
	d := &GenericSwitch{Identify: sensorIdentify(env, cfg)}
	var err error
	if d.Switch, err = switchcluster.New(env, switchcluster.Config{Features: SwitchFeatures, MultiPressMax: cfg.MultiPressMax}); err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeGenericSwitch}, d.Identify, d.Switch)
	return d, nil
}

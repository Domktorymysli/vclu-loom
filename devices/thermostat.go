package devices

import (
	"errors"

	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/thermostat"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/endpoint"
)

// TypeThermostat is the Thermostat device type (data_model/1.4.2 Thermostat.xml).
var TypeThermostat = endpoint.DeviceType{ID: 0x0301, Revision: 4}

// ThermostatConfig is the application side of a thermostat: heating by default, an air
// conditioner with Cooling (and CoolingOnly when it cannot heat). Temperatures are in
// 0.01 °C. The callbacks run outside the node loop, one call at a time per callback, with
// the latest value.
type ThermostatConfig struct {
	SetHeatingSetpoint func(centi int16) error            // the heating target
	SetCoolingSetpoint func(centi int16) error            // the cooling target (Cooling)
	SetSystemMode      func(mode tc.SystemModeEnum) error // Off, Heat, Cool, Auto, FanOnly, Dry as configured
	Identify           func(active bool) error            // nil: nothing to show
	// Cooling adds cooling; CoolingOnly drops heating (implies Cooling); Auto adds
	// SystemModeAuto with a deadband between the setpoints (needs heating and cooling).
	Cooling, CoolingOnly, Auto bool
	// FanOnly and Dry add those SystemModes (an air conditioner's fan and dry programs).
	FanOnly, Dry bool
	// AbsMin/AbsMax Heat/CoolSetpointLimit, what the device can do; each 0 takes its own
	// default: 7.00 and 30.00 °C (heating), 16.00 and 32.00 °C (cooling). Controllers may
	// narrow them with the Min/Max*SetpointLimit attributes.
	AbsMinHeat, AbsMaxHeat int16
	AbsMinCool, AbsMaxCool int16
	// DeadBand is the minimum distance of the setpoints with Auto, in 0.1 °C; 0 is 2.0 °C.
	DeadBand int8
	// RunningState serves ThermostatRunningState; report it with Thermostat.ReportHeating,
	// ReportCooling or ReportRunningState.
	RunningState bool
	// Defaults when nothing is stored yet.
	HeatingSetpoint int16 // 0 is 20.00 °C
	CoolingSetpoint int16 // 0 is 26.00 °C
	SystemMode      tc.SystemModeEnum
}

// Thermostat is a Thermostat (0x0301): Identify, Groups and Thermostat with the Heating
// feature, Cooling, or both with AutoMode. Report the room temperature with
// Thermostat.ReportLocalTemperature and the device's own changes with ReportHeatingSetpoint,
// ReportCoolingSetpoint and ReportSystemMode.
type Thermostat struct {
	*endpoint.Endpoint
	Identify   *identify.Server
	Groups     *groups.Server
	Thermostat *thermostat.Server
}

// NewThermostat builds a Thermostat; invalid limits or features are an error.
func NewThermostat(env *endpoint.Env, cfg ThermostatConfig) (*Thermostat, error) {
	f := tc.FeatureHeating
	switch {
	case cfg.CoolingOnly && cfg.Auto:
		return nil, errors.New("devices: a cooling-only thermostat has no Auto")
	case cfg.CoolingOnly:
		f = tc.FeatureCooling
	case cfg.Auto:
		f |= tc.FeatureCooling | tc.FeatureAutoMode
	case cfg.Cooling:
		f |= tc.FeatureCooling
	}
	d := &Thermostat{}
	d.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeNone, Output: cfg.Identify})
	d.Groups = groups.New(env, groups.Config{Identifying: d.Identify.Identifying})
	var err error
	d.Thermostat, err = thermostat.New(env, thermostat.Config{Features: f,
		AbsMinHeat: cfg.AbsMinHeat, AbsMaxHeat: cfg.AbsMaxHeat, AbsMinCool: cfg.AbsMinCool, AbsMaxCool: cfg.AbsMaxCool,
		DeadBand: cfg.DeadBand, HeatingSetpoint: cfg.HeatingSetpoint, CoolingSetpoint: cfg.CoolingSetpoint,
		SystemMode: cfg.SystemMode, FanOnly: cfg.FanOnly, Dry: cfg.Dry, RunningState: cfg.RunningState,
		SetHeatingSetpoint: cfg.SetHeatingSetpoint, SetCoolingSetpoint: cfg.SetCoolingSetpoint, SetSystemMode: cfg.SetSystemMode})
	if err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeThermostat}, d.Identify, d.Groups, d.Thermostat)
	return d, nil
}

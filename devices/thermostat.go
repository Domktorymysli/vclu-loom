package devices

import (
	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/thermostat"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/endpoint"
)

// TypeThermostat is the Thermostat device type (data_model/1.4.2 Thermostat.xml).
var TypeThermostat = endpoint.DeviceType{ID: 0x0301, Revision: 4}

// ThermostatConfig is the application side of a heating thermostat. Temperatures are in
// 0.01 °C. The callbacks run outside the node loop, one call at a time per callback, with
// the latest value.
type ThermostatConfig struct {
	SetHeatingSetpoint func(centi int16) error            // the target temperature
	SetSystemMode      func(mode tc.SystemModeEnum) error // SystemModeOff or SystemModeHeat
	Identify           func(active bool) error            // nil: nothing to show
	// AbsMinHeatSetpointLimit and AbsMaxHeatSetpointLimit, what the device can do; 0 is 7.00
	// and 30.00 °C respectively. Controllers may narrow them with Min/MaxHeatSetpointLimit.
	AbsMinHeat, AbsMaxHeat int16
	// RunningState serves ThermostatRunningState; report it with Thermostat.ReportHeating.
	RunningState bool
	// Defaults when nothing is stored yet.
	HeatingSetpoint int16 // 0 is 20.00 °C
	SystemMode      tc.SystemModeEnum
}

// Thermostat is a Thermostat (0x0301) that heats: Identify, Groups and Thermostat with the
// Heating feature. Report the room temperature with Thermostat.ReportLocalTemperature and
// the device's own changes with ReportHeatingSetpoint and ReportSystemMode.
type Thermostat struct {
	*endpoint.Endpoint
	Identify   *identify.Server
	Groups     *groups.Server
	Thermostat *thermostat.Server
}

// NewThermostat builds a Thermostat; invalid limits are an error.
func NewThermostat(env *endpoint.Env, cfg ThermostatConfig) (*Thermostat, error) {
	d := &Thermostat{}
	d.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeNone, Output: cfg.Identify})
	d.Groups = groups.New(env, groups.Config{Identifying: d.Identify.Identifying})
	var err error
	d.Thermostat, err = thermostat.New(env, thermostat.Config{AbsMinHeat: cfg.AbsMinHeat, AbsMaxHeat: cfg.AbsMaxHeat,
		HeatingSetpoint: cfg.HeatingSetpoint, SystemMode: cfg.SystemMode, RunningState: cfg.RunningState,
		SetHeatingSetpoint: cfg.SetHeatingSetpoint, SetSystemMode: cfg.SetSystemMode})
	if err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeThermostat}, d.Identify, d.Groups, d.Thermostat)
	return d, nil
}

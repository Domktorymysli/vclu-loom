package thermostat

// The application side (docs/notes/app-api.md): outputs at start, Report, reverts after a
// failed callback, persistence and the configured limits.

import (
	"errors"
	"slices"
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// A native thermostat drives its outputs with the stored values when built; a bridged one does not.
func TestOutputsAtStart(t *testing.T) {
	store := storage.NewMemory()
	env, _, _ := et.Env(store)
	var sp []int16
	var modes []tc.SystemModeEnum
	if _, err := New(env, Config{HeatingSetpoint: 2150, SystemMode: tc.SystemModeHeat,
		SetHeatingSetpoint: func(v int16) error { sp = append(sp, v); return nil },
		SetSystemMode:      func(m tc.SystemModeEnum) error { modes = append(modes, m); return nil }}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sp, []int16{2150}) || !slices.Equal(modes, []tc.SystemModeEnum{tc.SystemModeHeat}) {
		t.Fatalf("start outputs %v %v", sp, modes)
	}
	f := newFixture(t, Config{}, store)
	wantStatus(t, "write", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2300), im.Success)
	wantStatus(t, "mode", f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat)), im.Success)
	f.s.Stop()

	again := newFixture(t, Config{}, store)
	again.is(tc.AttributeOccupiedHeatingSetpoint, 2300)
	again.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))

	env, _, _ = et.Env(store)
	env.Bridged = true
	var got []int16
	b, err := New(env, Config{SetHeatingSetpoint: func(v int16) error { got = append(got, v); return nil },
		SetSystemMode: func(tc.SystemModeEnum) error { t.Fatal("mode output on a bridged Env"); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 || b.OccupiedHeatingSetpoint() != 2300 {
		t.Fatalf("bridged: outputs %v, setpoint %d", got, b.OccupiedHeatingSetpoint())
	}
}

// Report changes the attributes without calling the outputs; values are clamped to the limits.
func TestReport(t *testing.T) {
	f := heating(t)
	f.setpts, f.modes = nil, nil
	if err := errors.Join(f.s.ReportHeatingSetpoint(2250), f.s.ReportSystemMode(tc.SystemModeHeat),
		f.s.ReportLocalTemperature(1980), f.s.ReportHeating(true)); err != nil {
		t.Fatal(err)
	}
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2250)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	f.is(tc.AttributeLocalTemperature, 1980)
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateHeat))
	if len(f.setpts) != 0 || len(f.modes) != 0 {
		t.Fatalf("outputs called: %v %v", f.setpts, f.modes)
	}
	if !f.dirty(tc.AttributeOccupiedHeatingSetpoint) || !f.dirty(tc.AttributeSystemMode) {
		t.Fatal("reports not reported")
	}
	_ = f.s.ReportHeatingSetpoint(3500)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000)
	_ = f.s.ReportSystemMode(tc.SystemModeCool) // not a mode of this thermostat: dropped
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	_ = f.s.ReportLocalTemperatureUnknown()
	if _, ok := f.readInt(tc.AttributeLocalTemperature); ok {
		t.Fatal("LocalTemperature not null")
	}
	_ = f.s.ReportHeating(false)
	f.is(tc.AttributeThermostatRunningState, 0)
}

// A failed callback puts the value back to the last confirmed one.
func TestFailedOutputReverts(t *testing.T) {
	f := heating(t)
	_ = f.s.ReportHeatingSetpoint(2100)
	f.setptErr = errors.New("CLU: no answer")
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2500)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2100)
	wantStatus(t, "raise", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 10), im.Failure)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2100)

	f.modeErr = errors.New("CLU: no answer")
	_ = f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat))
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
}

// Config limits: AbsMin/AbsMax come from the Config; an invalid pair is an error.
func TestConfigLimits(t *testing.T) {
	f := newFixture(t, Config{AbsMinHeat: 500, AbsMaxHeat: 2800, HeatingSetpoint: 2900}, nil)
	f.is(tc.AttributeAbsMinHeatSetpointLimit, 500)
	f.is(tc.AttributeAbsMaxHeatSetpointLimit, 2800)
	f.is(tc.AttributeMinHeatSetpointLimit, 500)
	f.is(tc.AttributeMaxHeatSetpointLimit, 2800)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2800) // the default clamped
	env, _, _ := et.Env(nil)
	if _, err := New(env, Config{AbsMinHeat: 3000, AbsMaxHeat: 1000}); err == nil {
		t.Fatal("AbsMin above AbsMax accepted")
	}
	if _, err := New(env, Config{AbsMinHeat: -30000, AbsMaxHeat: 1000}); err == nil {
		t.Fatal("AbsMin below absolute zero accepted")
	}
}

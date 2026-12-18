package thermostat

// Edge cases of COOL and AUTO beyond the ported tests: cooling setpoints at and outside each
// limit, deadband pushes at the edges of the limits, failing outputs with a pushed setpoint,
// feature gating both ways, restarts and the deadband repair, reports, running state relays
// and Config checks. Requirements are named by their spec section (CONFORMANCE.md).

import (
	"errors"
	"slices"
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// R-SP-RANGE for cooling (4.3 OccupiedCoolingSetpoint): within MinCool..MaxCoolSetpointLimit;
// one step outside is CONSTRAINT_ERROR, changes nothing and drives nothing.
func TestEdgeCoolSetpointBoundaries(t *testing.T) {
	f := withFeatures(t, tc.FeatureCooling)
	wantStatus(t, "min 1800", f.writeInt(tc.AttributeMinCoolSetpointLimit, 1800), im.Success)
	wantStatus(t, "max 2800", f.writeInt(tc.AttributeMaxCoolSetpointLimit, 2800), im.Success)
	f.coolpts = nil
	for _, c := range []struct {
		v    int64
		want im.Status
	}{
		{1799, im.ConstraintError}, {1800, im.Success}, {1801, im.Success},
		{2799, im.Success}, {2800, im.Success}, {2801, im.ConstraintError},
		{1600, im.ConstraintError}, {3200, im.ConstraintError}, {-27316, im.ConstraintError}, {32768, im.ConstraintError},
	} {
		before := f.s.OccupiedCoolingSetpoint()
		wantStatus(t, "write", f.writeInt(tc.AttributeOccupiedCoolingSetpoint, c.v), c.want)
		if c.want != im.Success && f.s.OccupiedCoolingSetpoint() != before {
			t.Fatalf("%d refused but the setpoint moved", c.v)
		}
	}
	if !slices.Equal(f.coolpts, []int16{1800, 1801, 2799, 2800}) {
		t.Fatalf("outputs %v", f.coolpts)
	}
	// RaiseLower Cool clamps to the limits; at a limit it sends nothing.
	f.coolpts = nil
	wantStatus(t, "+127", f.raiseLower(tc.SetpointRaiseLowerModeCool, 127), im.Success)
	wantStatus(t, "+1 at max", f.raiseLower(tc.SetpointRaiseLowerModeBoth, 1), im.Success)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2800)
	wantStatus(t, "-128", f.raiseLower(tc.SetpointRaiseLowerModeCool, -128), im.Success)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 1800)
	if !slices.Equal(f.coolpts, []int16{1800}) {
		t.Fatalf("raise/lower outputs %v", f.coolpts)
	}
	for _, a := range []tc.AttributeID{tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit} {
		wantStatus(t, "below abs", f.writeInt(a, 1599), im.ConstraintError)
		wantStatus(t, "above abs", f.writeInt(a, 3201), im.ConstraintError)
	}
}

// R-DEADBAND (4.3 MinSetpointDeadBand, Min/Max limits): at the edges of the limits the
// setpoint not written moves, and when it cannot, the written one gives way.
func TestEdgeDeadbandPushes(t *testing.T) {
	f := withFeatures(t, allAuto)
	both := func(step string, heat, cool int64) {
		t.Helper()
		f.is(tc.AttributeOccupiedHeatingSetpoint, heat)
		f.is(tc.AttributeOccupiedCoolingSetpoint, cool)
		if f.s.OccupiedCoolingSetpoint()-f.s.OccupiedHeatingSetpoint() < 200 {
			t.Fatalf("%s: deadband broken", step)
		}
	}
	wantStatus(t, "heat at max", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 3000), im.Success)
	both("heat at max", 3000, 3200) // cooling pushed to its maximum exactly
	wantStatus(t, "MaxCool 3100", f.writeInt(tc.AttributeMaxCoolSetpointLimit, 3100), im.Success)
	f.is(tc.AttributeMaxHeatSetpointLimit, 2900) // the heat limit keeps the deadband
	both("MaxCool 3100", 2900, 3100)
	wantStatus(t, "MinHeat 1500", f.writeInt(tc.AttributeMinHeatSetpointLimit, 1500), im.Success)
	f.is(tc.AttributeMinCoolSetpointLimit, 1700)
	wantStatus(t, "cool at min", f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 1700), im.Success)
	both("cool at min", 1500, 1700) // heating pushed to its minimum exactly
	f.setpts, f.coolpts = nil, nil
	wantStatus(t, "cool -1 at min", f.raiseLower(tc.SetpointRaiseLowerModeCool, -10), im.Success)
	both("cool -1 at min", 1500, 1700)
	wantStatus(t, "heat +3", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 30), im.Success)
	both("heat +3", 1800, 2000)
	wantStatus(t, "heat +12.7", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 127), im.Success)
	both("heat +12.7", 2900, 3100)
	if !slices.Equal(f.setpts, []int16{1800, 2900}) || !slices.Equal(f.coolpts, []int16{2000, 3100}) {
		t.Fatalf("outputs heat %v cool %v", f.setpts, f.coolpts)
	}
	// A lowered heat limit pulls the heating setpoint down; the cooling one stays. The limits
	// keep the deadband, so a setpoint written within them always finds room for the other.
	wantStatus(t, "MaxHeat 1500", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 1500), im.Success)
	both("MaxHeat 1500", 1500, 3100)
	wantStatus(t, "cool 1700", f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 1700), im.Success)
	both("cool 1700", 1500, 1700)
	// A minimum heat limit raised into the cooling range pushes the cooling limit and both
	// setpoints (FixUserLimitDeadband, then FixRange).
	wantStatus(t, "MaxHeat 2900", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2900), im.Success)
	wantStatus(t, "MinHeat 2500", f.writeInt(tc.AttributeMinHeatSetpointLimit, 2500), im.Success)
	f.is(tc.AttributeMinCoolSetpointLimit, 2700)
	both("MinHeat 2500", 2500, 2700)
}

// A failed output with a pushed setpoint: the failed one goes back to its last confirmed
// value through the same fix; the pushed one stays where its output took it.
func TestEdgeDeadbandFailedOutput(t *testing.T) {
	f := withFeatures(t, allAuto)
	f.coolErr = errNoAnswer
	wantStatus(t, "cool 2100", f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2100), im.Success) // a write answers at once
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1900)                                               // pushed, taken by its output
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2600)                                               // reverted
	f.coolErr = nil
	f.setptErr = errNoAnswer
	wantStatus(t, "raise heat", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 60), im.Failure) // deferred: the failure answers
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1900)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2700) // pushed by 2500 + deadband, taken
	f.modeErr = errNoAnswer
	_ = f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeCool))
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
}

// R-FEAT, R-MODE, R-SRL: a heating-only thermostat refuses everything of cooling, and a
// cooling-only one everything of heating.
func TestEdgeFeatureGating(t *testing.T) {
	h := heating(t)
	wantStatus(t, "Cool", h.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeCool)), im.ConstraintError)
	wantStatus(t, "raise Cool", h.raiseLower(tc.SetpointRaiseLowerModeCool, 1), im.InvalidCommand)
	wantStatus(t, "write cool", h.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2500), im.UnsupportedAttribute)
	wantStatus(t, "write cool limit", h.writeInt(tc.AttributeMaxCoolSetpointLimit, 2500), im.UnsupportedAttribute)
	if _, err := et.Read(h.s, uint32(tc.AttributeOccupiedCoolingSetpoint)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Fatalf("cooling setpoint read: %v", err)
	}
	_ = h.s.ReportCoolingSetpoint(2500)
	_ = h.s.ReportCooling(true)
	h.is(tc.AttributeThermostatRunningState, 0)
	if len(h.coolpts) != 0 {
		t.Fatal("cooling output on a heating thermostat")
	}

	c := withFeatures(t, tc.FeatureCooling)
	wantStatus(t, "Heat", c.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat)), im.ConstraintError)
	wantStatus(t, "raise Heat", c.raiseLower(tc.SetpointRaiseLowerModeHeat, 1), im.InvalidCommand)
	wantStatus(t, "raise Both", c.raiseLower(tc.SetpointRaiseLowerModeBoth, 1), im.Success) // the cooling setpoint
	c.is(tc.AttributeOccupiedCoolingSetpoint, 2610)
	wantStatus(t, "write heat", c.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2000), im.UnsupportedAttribute)
	_ = c.s.ReportHeating(true)
	c.is(tc.AttributeThermostatRunningState, 0)
	if len(c.setpts) != 0 {
		t.Fatal("heating output on a cooling thermostat")
	}
}

// R-PERSIST and the start repair: cooling values come back after a restart; stored values a
// larger configured deadband breaks are repaired keeping the heating side (the outputs get
// the repaired values).
func TestEdgeRestartCooling(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{Features: allAuto}, store)
	_ = f.writeInt(tc.AttributeMinCoolSetpointLimit, 1800)
	_ = f.writeInt(tc.AttributeMaxCoolSetpointLimit, 3100)
	_ = f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2600)
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2400)
	_ = f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeAuto))
	f.s.Stop()

	g := newFixture(t, Config{Features: allAuto}, store)
	g.is(tc.AttributeMinCoolSetpointLimit, 1800)
	g.is(tc.AttributeMaxCoolSetpointLimit, 3100)
	g.is(tc.AttributeOccupiedCoolingSetpoint, 2600)
	g.is(tc.AttributeOccupiedHeatingSetpoint, 2400)
	g.is(tc.AttributeSystemMode, int64(tc.SystemModeAuto))

	env, _, _ := et.Env(store)
	var heat, cool []int16
	s, err := New(env, Config{Features: allAuto, DeadBand: 50,
		SetHeatingSetpoint: func(v int16) error { heat = append(heat, v); return nil },
		SetCoolingSetpoint: func(v int16) error { cool = append(cool, v); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	// Max limits 3000 and 3100 are 1.0 °C apart: the cooling one cannot rise by 5.0 °C past
	// its absolute 3200, so it goes there and the heating one to 3200 - 500.
	if s.MaxHeatSetpointLimit() != 2700 || s.MaxCoolSetpointLimit() != 3200 || s.OccupiedHeatingSetpoint() != 2400 ||
		s.OccupiedCoolingSetpoint() != 2900 {
		t.Fatalf("repair: max heat %d, max cool %d, heat %d, cool %d", s.MaxHeatSetpointLimit(), s.MaxCoolSetpointLimit(),
			s.OccupiedHeatingSetpoint(), s.OccupiedCoolingSetpoint())
	}
	if !slices.Equal(heat, []int16{2400}) || !slices.Equal(cool, []int16{2900}) {
		t.Fatalf("start outputs heat %v cool %v", heat, cool)
	}
	// Auto stored, the features changed to heat and cool without AUTO: the mode falls back to Off.
	n := newFixture(t, Config{Features: heatCool}, store)
	n.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
}

// Reports of cooling: clamped to the limits, confirmed without the output; with AUTO a
// heating setpoint closer than the deadband is pushed and sent.
func TestEdgeReportCooling(t *testing.T) {
	f := withFeatures(t, allAuto)
	_ = f.s.ReportCoolingSetpoint(4000)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 3200)
	_ = f.s.ReportCoolingSetpoint(2100)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2100)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1900)
	if len(f.coolpts) != 0 || !slices.Equal(f.setpts, []int16{1900}) {
		t.Fatalf("outputs heat %v cool %v", f.setpts, f.coolpts)
	}
	// The report is the confirmed value: a failing write reverts to it.
	f.coolErr = errNoAnswer
	_ = f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2800)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2100)
	for _, m := range []tc.SystemModeEnum{tc.SystemModeCool, tc.SystemModeAuto, tc.SystemModeHeat} {
		_ = f.s.ReportSystemMode(m)
		f.is(tc.AttributeSystemMode, int64(m))
	}
	_ = f.s.ReportSystemMode(tc.SystemModeDry) // not configured: dropped
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
}

// R-RS: the relays are set one by one without clearing the others; a whole bitmap can be
// reported; relays of a missing feature are dropped.
func TestEdgeRunningStateRelays(t *testing.T) {
	f := withFeatures(t, heatCool)
	_ = f.s.ReportCooling(true)
	_ = f.s.ReportHeating(true)
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateCool|tc.RelayStateHeat))
	_ = f.s.ReportHeating(false)
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateCool))
	_ = f.s.ReportRunningState(tc.RelayStateCool | tc.RelayStateFan | tc.RelayStateFanStage2)
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateCool|tc.RelayStateFan|tc.RelayStateFanStage2))
	_ = f.s.ReportRunningState(0x80)
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateCool|tc.RelayStateFan|tc.RelayStateFanStage2))
}

// The Config: the feature rules of 4.3 (HEAT or COOL, AUTO needs both), the cooling limits,
// the deadband, a SystemMode the features allow, limits that leave room for the deadband.
func TestConfigCooling(t *testing.T) {
	env, _, _ := et.Env(nil)
	for name, cfg := range map[string]Config{
		"AUTO without cooling": {Features: tc.FeatureHeating | tc.FeatureAutoMode},
		"OCC":                  {Features: tc.FeatureHeating | tc.FeatureOccupancy},
		"cool limits":          {Features: tc.FeatureCooling, AbsMinCool: 3000, AbsMaxCool: 2000},
		"negative deadband":    {Features: allAuto, DeadBand: -1},
		"Heat on cooling":      {Features: tc.FeatureCooling, SystemMode: tc.SystemModeHeat},
		"Auto without AUTO":    {Features: heatCool, SystemMode: tc.SystemModeAuto},
		"no room":              {Features: allAuto, AbsMinHeat: 2000, AbsMaxHeat: 2100, AbsMinCool: 2000, AbsMaxCool: 2100},
	} {
		if _, err := New(env, cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	f := newFixture(t, Config{Features: allAuto, AbsMaxCool: 3000, AbsMinCool: 1600, HeatingSetpoint: 2950, CoolingSetpoint: 2000}, nil)
	f.is(tc.AttributeMaxHeatSetpointLimit, 2800) // the limits keep the deadband from the start
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2800)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 3000)
	f.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationCoolingAndHeating))
}

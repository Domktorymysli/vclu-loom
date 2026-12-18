package thermostat

// Cases matter.js tests for AUTO (packages/node/test/behaviors/thermostat/ThermostatBehaviorTest.ts,
// "startup reconciliation" and "AutoMode limit deadband"; read, no code taken), each checked
// against the model of tstat_utils.py as well where it is a write.

import (
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

// Start values that break the deadband or the limits are repaired at start.
func TestMatterJSStartupReconciliation(t *testing.T) {
	for name, c := range map[string]struct {
		cfg                                Config
		minHeat, maxHeat, minCool, maxCool int16
		heat, cool                         int16
	}{
		"raises the cool limit": {Config{AbsMinHeat: 1500, AbsMaxHeat: 3000}, 1500, 3000, 1700, 3200, 2000, 2600},
		"moves the cooling setpoint": {Config{HeatingSetpoint: 2100, CoolingSetpoint: 2200},
			700, 3000, 1600, 3200, 2100, 2300},
		"clamps then moves": {Config{HeatingSetpoint: 3100}, 700, 3000, 1600, 3200, 3000, 3200},
		"pulls the heat limit back": {Config{AbsMaxHeat: 3500, AbsMinHeat: 700, DeadBand: 1},
			700, 3190, 1600, 3200, 2000, 2600},
	} {
		c.cfg.Features = allAuto
		f := newFixture(t, c.cfg, nil)
		p := f.s.sp
		if p.heatL.min != c.minHeat || p.heatL.max != c.maxHeat || p.coolL.min != c.minCool || p.coolL.max != c.maxCool ||
			p.heatSP != c.heat || p.coolSP != c.cool {
			t.Errorf("%s: heat %d..%d @%d, cool %d..%d @%d", name, p.heatL.min, p.heatL.max, p.heatSP, p.coolL.min, p.coolL.max, p.coolSP)
		}
	}
	// "fails startup ... when the absolute limits leave no room for the deadband"
	env, _, _ := et.Env(nil)
	if _, err := New(env, Config{Features: allAuto, AbsMinHeat: 2900, AbsMaxHeat: 3000, AbsMinCool: 1600, AbsMaxCool: 3000}); err == nil {
		t.Error("no room for the deadband accepted")
	}
}

// Limit writes with AUTO: the coupled limit moves, or the written one is pinned back, or the
// write is refused when no fix exists.
func TestMatterJSLimitDeadband(t *testing.T) {
	type step struct {
		a    tc.AttributeID
		v    int32
		want map[tc.AttributeID]int64
	}
	for name, c := range map[string]struct {
		cfg   Config
		steps []step
	}{
		"raises the coupled cool limit": {Config{}, []step{{tc.AttributeMinHeatSetpointLimit, 1410,
			map[tc.AttributeID]int64{tc.AttributeMinHeatSetpointLimit: 1410, tc.AttributeMinCoolSetpointLimit: 1610}}}},
		"lowers the coupled heat limit": {Config{}, []step{{tc.AttributeMaxCoolSetpointLimit, 3190,
			map[tc.AttributeID]int64{tc.AttributeMaxCoolSetpointLimit: 3190, tc.AttributeMaxHeatSetpointLimit: 2990}}}},
		"no adjustment needed": {Config{}, []step{{tc.AttributeMinHeatSetpointLimit, 1000,
			map[tc.AttributeID]int64{tc.AttributeMinHeatSetpointLimit: 1000, tc.AttributeMinCoolSetpointLimit: 1600}}}},
		"pins the written limit back": {Config{AbsMinCool: 1600, AbsMaxCool: 3000}, []step{{tc.AttributeMaxHeatSetpointLimit, 2900,
			map[tc.AttributeID]int64{tc.AttributeMaxCoolSetpointLimit: 3000, tc.AttributeMaxHeatSetpointLimit: 2800}}}},
		"clamps a setpoint the limit crosses": {Config{HeatingSetpoint: 1400, CoolingSetpoint: 1650}, []step{{tc.AttributeMinCoolSetpointLimit, 1700,
			map[tc.AttributeID]int64{tc.AttributeMinCoolSetpointLimit: 1700, tc.AttributeOccupiedCoolingSetpoint: 1700}}}},
		"nudges the coupled setpoint": {Config{HeatingSetpoint: 1410, CoolingSetpoint: 1610}, []step{{tc.AttributeMaxCoolSetpointLimit, 1600,
			map[tc.AttributeID]int64{tc.AttributeOccupiedCoolingSetpoint: 1600, tc.AttributeOccupiedHeatingSetpoint: 1400}}}},
	} {
		t.Run(name, func(t *testing.T) {
			c.cfg.Features = allAuto
			f := newFixture(t, c.cfg, nil)
			r := &tstatRig{fixture: f, m: modelOf(f.s)}
			for _, s := range c.steps {
				r.write(s.a, s.v) // status and values as the certification model says
				for a, v := range s.want {
					if got, _ := f.readInt(a); got != v {
						t.Errorf("attribute %#x = %d, want %d", a, got, v)
					}
				}
			}
		})
	}
	// "rejects a limit write the fix leaves invalid": the cool minimum cannot rise 2.0 °C above
	// 30.50 °C, so FixUserLimitDeadband falls back to the absolute cool minimum and pulls the heat
	// minimum to 14.00 °C, below its absolute 15.00 °C: CONSTRAINT_ERROR, nothing changes (CHIP
	// Setpoints::Valid, matter.js). tstat_utils.py valid (:270) does not check user limits against
	// the absolute ones and would accept it (CONFORMANCE.md).
	f := newFixture(t, Config{Features: allAuto, AbsMinHeat: 1500, AbsMaxHeat: 3200}, nil)
	before := f.s.sp
	wantStatus(t, "unfixable", f.writeInt(tc.AttributeMinHeatSetpointLimit, 3050), im.ConstraintError)
	if f.s.sp != before || before.heatL.max != 3000 || before.coolL.min != 1700 {
		t.Fatalf("before %+v, after %+v", before, f.s.sp)
	}
	if st, _ := modelOf(f.s).write(tc.AttributeMinHeatSetpointLimit, 3050); st != im.Success {
		t.Fatalf("the model now refuses it too (%v): drop this note", st)
	}
}

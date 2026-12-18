package thermostat

// The COOL and AUTO cases of connectedhomeip TestThermostatCluster.cpp and
// TestThermostatSetpoints.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests), and the COOL and AUTO steps of TC_TSTAT_2_2.py
// and TC_TSTAT_2_3.py (cert-python/) against the model of tstat_utils.py (model_test.go).

import (
	"slices"
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/im"
)

const (
	heatCool = tc.FeatureHeating | tc.FeatureCooling
	allAuto  = heatCool | tc.FeatureAutoMode
)

func withFeatures(t *testing.T, f tc.Feature) *fixture {
	return newFixture(t, Config{Features: f, RunningState: true}, nil)
}

// TestThermostatSetpoints.cpp:156 TestSetpointsLogic: a deadband violation is fixed by
// moving the setpoint not written; limit changes go through the same fix.
func TestCHIPSetpointsLogic(t *testing.T) {
	p := setpoints{heat: true, cool: true, auto: true, db: 200, absHeat: limits{700, 3000}, absCool: limits{1600, 3200}}
	p.heatL, p.coolL, p.heatSP, p.coolSP = p.absHeat, p.absCool, 2000, 2600
	if !p.valid() {
		t.Fatal("defaults not valid")
	}
	p.heatSP, p.coolSP = 2450, 2550
	if p.valid() {
		t.Fatal("deadband violation valid")
	}
	var ch attrSet
	ch.add(tc.AttributeOccupiedHeatingSetpoint)
	if !p.fix(&ch) || p.coolSP-p.heatSP < 200 || p.coolSP != 2650 {
		t.Fatalf("fix: heat %d cool %d", p.heatSP, p.coolSP)
	}
}

// TestThermostatCluster.cpp:35 TestClusterRevisionAndFeatureMap with HEAT, COOL and AUTO.
func TestCHIPFeatureMapAuto(t *testing.T) {
	f := withFeatures(t, allAuto)
	if i := f.s.Info(); i.Revision != tc.Revision || i.FeatureMap != uint32(allAuto) {
		t.Fatalf("revision %d, features %#x", i.Revision, i.FeatureMap)
	}
}

// TestThermostatCluster.cpp:55 and :81 for the cooling and auto attributes: each feature
// brings its attributes (4.3 attribute conformance: COOL the cooling setpoint and limits,
// AUTO MinSetpointDeadBand), no more.
func TestCHIPAttributeListCooling(t *testing.T) {
	heatAttrs := []tc.AttributeID{tc.AttributeOccupiedHeatingSetpoint, tc.AttributeAbsMinHeatSetpointLimit,
		tc.AttributeAbsMaxHeatSetpointLimit, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit}
	coolAttrs := []tc.AttributeID{tc.AttributeOccupiedCoolingSetpoint, tc.AttributeAbsMinCoolSetpointLimit,
		tc.AttributeAbsMaxCoolSetpointLimit, tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit}
	for _, c := range []struct {
		f                tc.Feature
		heat, cool, auto bool
	}{{tc.FeatureCooling, false, true, false}, {heatCool, true, true, false}, {allAuto, true, true, true}} {
		got := withFeatures(t, c.f).s
		ids := attributeIDs(got)
		for _, a := range heatAttrs {
			if slices.Contains(ids, uint32(a)) != c.heat {
				t.Errorf("features %#x: attribute %#x served %v", c.f, a, !c.heat)
			}
		}
		for _, a := range coolAttrs {
			if slices.Contains(ids, uint32(a)) != c.cool {
				t.Errorf("features %#x: attribute %#x served %v", c.f, a, !c.cool)
			}
		}
		if slices.Contains(ids, uint32(tc.AttributeMinSetpointDeadBand)) != c.auto {
			t.Errorf("features %#x: MinSetpointDeadBand", c.f)
		}
	}
}

// TestThermostatSetpoints.cpp:194 TestOccupiedHeatingAndCoolingSetpointsAttributes (AUTO; no
// events in 1.4.2): defaults 2000 and 2600, both written, both reported and sent.
func TestCHIPOccupiedHeatingAndCoolingSetpoints(t *testing.T) {
	f := withFeatures(t, allAuto)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2600)
	wantStatus(t, "heat 2100", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2100), im.Success)
	if !f.dirty(tc.AttributeOccupiedHeatingSetpoint) || !slices.Equal(f.setpts, []int16{2100}) {
		t.Fatalf("heating: outputs %v", f.setpts)
	}
	wantStatus(t, "cool 2500", f.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2500), im.Success)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2500)
	if !f.dirty(tc.AttributeOccupiedCoolingSetpoint) || !slices.Equal(f.coolpts, []int16{2500}) {
		t.Fatalf("cooling: outputs %v", f.coolpts)
	}
}

// TestThermostatSetpoints.cpp:265 TestAbsAndMinMaxLimitsAttributes (HEAT and COOL).
func TestCHIPAbsAndMinMaxLimitsCooling(t *testing.T) {
	f := withFeatures(t, heatCool)
	f.is(tc.AttributeAbsMinHeatSetpointLimit, 700)
	f.is(tc.AttributeAbsMaxHeatSetpointLimit, 3000)
	f.is(tc.AttributeAbsMinCoolSetpointLimit, 1600)
	f.is(tc.AttributeAbsMaxCoolSetpointLimit, 3200)
	for _, a := range []tc.AttributeID{tc.AttributeAbsMinCoolSetpointLimit, tc.AttributeAbsMaxCoolSetpointLimit} {
		wantStatus(t, "abs cool", f.writeInt(a, 2000), im.UnsupportedWrite)
	}
	wantStatus(t, "MinHeat 900", f.writeInt(tc.AttributeMinHeatSetpointLimit, 900), im.Success)
	f.is(tc.AttributeMinHeatSetpointLimit, 900)
	f.is(tc.AttributeMaxCoolSetpointLimit, 3200)
	wantStatus(t, "MaxCool 3100", f.writeInt(tc.AttributeMaxCoolSetpointLimit, 3100), im.Success)
	f.is(tc.AttributeMaxCoolSetpointLimit, 3100)
}

// TestThermostatSetpoints.cpp:321 TestSetpointRaiseLowerCommand (HEAT, COOL, AUTO).
func TestCHIPSetpointRaiseLowerCooling(t *testing.T) {
	f := withFeatures(t, allAuto)
	steps := []struct {
		mode       tc.SetpointRaiseLowerModeEnum
		amount     int8
		heat, cool int64
	}{
		{tc.SetpointRaiseLowerModeHeat, 10, 2100, 2600},
		{tc.SetpointRaiseLowerModeHeat, -20, 1900, 2600},
		{tc.SetpointRaiseLowerModeCool, 15, 1900, 2750},
		{tc.SetpointRaiseLowerModeBoth, 10, 2000, 2850},
	}
	for _, s := range steps {
		wantStatus(t, "raise/lower", f.raiseLower(s.mode, s.amount), im.Success)
		f.is(tc.AttributeOccupiedHeatingSetpoint, s.heat)
		f.is(tc.AttributeOccupiedCoolingSetpoint, s.cool)
	}
	wantStatus(t, "mode 0x99", f.raiseLower(0x99, 10), im.InvalidCommand)
	if !slices.Equal(f.setpts, []int16{2100, 1900, 2000}) || !slices.Equal(f.coolpts, []int16{2750, 2850}) {
		t.Fatalf("outputs heat %v cool %v", f.setpts, f.coolpts)
	}
}

// TestThermostatCluster.cpp:178 TestSystemModeValidationAndEvents (HEAT and COOL): Heat and
// Cool accepted, Auto refused without AUTO. CHIP also accepts EmergencyHeat, Precooling,
// FanOnly, Dry and Sleep; here only FanOnly and Dry, when configured (CONFORMANCE.md).
func TestCHIPSystemModeCooling(t *testing.T) {
	f := withFeatures(t, heatCool)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
	for _, m := range []tc.SystemModeEnum{tc.SystemModeHeat, tc.SystemModeCool} {
		wantStatus(t, "mode", f.writeUint(tc.AttributeSystemMode, uint64(m)), im.Success)
		f.is(tc.AttributeSystemMode, int64(m))
	}
	for _, m := range []tc.SystemModeEnum{tc.SystemModeAuto, tc.SystemModeEmergencyHeat, tc.SystemModePrecooling,
		tc.SystemModeFanOnly, tc.SystemModeDry, tc.SystemModeSleep, 0xFF} {
		wantStatus(t, "refused", f.writeUint(tc.AttributeSystemMode, uint64(m)), im.ConstraintError)
	}
	if !slices.Equal(f.modes, []tc.SystemModeEnum{tc.SystemModeHeat, tc.SystemModeCool}) {
		t.Fatalf("outputs %v", f.modes)
	}
	auto := newFixture(t, Config{Features: allAuto, FanOnly: true, Dry: true}, nil)
	for _, m := range []tc.SystemModeEnum{tc.SystemModeAuto, tc.SystemModeFanOnly, tc.SystemModeDry, tc.SystemModeOff} {
		wantStatus(t, "AUTO", auto.writeUint(tc.AttributeSystemMode, uint64(m)), im.Success)
	}
	// :228 TestSystemModeConstraintsWithoutFeatures, the other way round: cooling only.
	cool := withFeatures(t, tc.FeatureCooling)
	for _, m := range []tc.SystemModeEnum{tc.SystemModeHeat, tc.SystemModeEmergencyHeat, tc.SystemModeAuto} {
		wantStatus(t, "no HEAT", cool.writeUint(tc.AttributeSystemMode, uint64(m)), im.ConstraintError)
	}
	wantStatus(t, "Cool", cool.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeCool)), im.Success)
}

// TestThermostatCluster.cpp:316 TestThermostatRunningModeAndRunningState with COOL, and :376
// TestRunningStateConstraintsWithoutFeatures for a cooling-only thermostat.
func TestCHIPRunningStateCooling(t *testing.T) {
	f := withFeatures(t, heatCool)
	for _, b := range []tc.RelayStateBitmap{tc.RelayStateCool, tc.RelayStateCool | tc.RelayStateCoolStage2 | tc.RelayStateFan, tc.RelayStateHeat} {
		if err := f.s.SetRunningState(b); err != nil {
			t.Fatal(err)
		}
		f.is(tc.AttributeThermostatRunningState, int64(b))
	}
	cool := withFeatures(t, tc.FeatureCooling)
	wantStatus(t, "Heat relay", cool.s.SetRunningState(tc.RelayStateHeat), im.ConstraintError)
	wantStatus(t, "Heat stage 2", cool.s.SetRunningState(tc.RelayStateHeatStage2), im.ConstraintError)
	wantStatus(t, "Cool relay", cool.s.SetRunningState(tc.RelayStateCool), im.Success)
}

// TestThermostatCluster.cpp:394 TestMinSetpointDeadBandBackwardsCompatibilityWrite: the
// deadband reads 20 (2.0 °C). CHIP takes writes of 0..127 and ignores them; here the
// attribute is not writable (write is optional in 1.4.2), which TC_TSTAT_2_2 step 11 skips
// with TSTAT.S.M.MinSetpointDeadBandWritable=0.
func TestCHIPMinSetpointDeadBand(t *testing.T) {
	f := withFeatures(t, allAuto)
	f.is(tc.AttributeMinSetpointDeadBand, 20)
	for _, a := range f.s.Info().Attributes {
		if a.ID == uint32(tc.AttributeMinSetpointDeadBand) && a.Write != 0 {
			t.Fatal("MinSetpointDeadBand writable")
		}
	}
	wantStatus(t, "write 15", f.writeInt(tc.AttributeMinSetpointDeadBand, 15), im.UnsupportedWrite)
	f.is(tc.AttributeMinSetpointDeadBand, 20)
	if g := newFixture(t, Config{Features: allAuto, DeadBand: 25}, nil); g.s.MinSetpointDeadBand() != 25 {
		t.Fatal("configured deadband")
	}
}

// TestThermostatCluster.cpp:294 TestControlSequenceOfOperation with TC_TSTAT_2_2.py step 12
// (:548): the sequences of each feature set; one that rules out the current SystemMode is
// INVALID_IN_STATE (CONFORMANCE.md).
func TestCHIPControlSequenceCooling(t *testing.T) {
	cool := withFeatures(t, tc.FeatureCooling)
	cool.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationCoolingOnly))
	wantStatus(t, "CoolingWithReheat", cool.writeUint(tc.AttributeControlSequenceOfOperation,
		uint64(tc.ControlSequenceOfOperationCoolingWithReheat)), im.Success)
	for _, v := range []uint64{2, 3, 4, 5, 6} {
		wantStatus(t, "not cooling", cool.writeUint(tc.AttributeControlSequenceOfOperation, v), im.ConstraintError)
	}
	both := withFeatures(t, heatCool)
	both.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationCoolingAndHeating))
	for _, v := range []tc.ControlSequenceOfOperationEnum{0, 1, 2, 3, 5, 4} {
		wantStatus(t, "any sequence", both.writeUint(tc.AttributeControlSequenceOfOperation, uint64(v)), im.Success)
	}
	_ = both.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat))
	wantStatus(t, "CoolingOnly in Heat", both.writeUint(tc.AttributeControlSequenceOfOperation,
		uint64(tc.ControlSequenceOfOperationCoolingOnly)), im.InvalidInState)
	_ = both.writeUint(tc.AttributeControlSequenceOfOperation, uint64(tc.ControlSequenceOfOperationHeatingOnly))
	wantStatus(t, "Cool in HeatingOnly", both.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeCool)), im.ConstraintError)
}

// tstatRig drives a fixture the way the Python TCs do: write_setpoint (tstat_utils.py:104)
// expects the model's status and, after a success, every setpoint and limit to equal the
// model's; send_raise_lower_and_verify (TC_TSTAT_2_2.py:121) likewise.
type tstatRig struct {
	*fixture
	m tstatState
}

func newRig(t *testing.T, f tc.Feature) *tstatRig {
	fx := withFeatures(t, f)
	r := &tstatRig{fixture: fx, m: modelOf(fx.s)}
	if !r.m.valid() {
		t.Fatalf("initial state not valid: %+v", r.m)
	}
	return r
}

func (r *tstatRig) write(a tc.AttributeID, v int32) {
	r.t.Helper()
	want, next := r.m.write(a, v)
	wantStatus(r.t, "write", r.writeInt(a, int64(v)), want)
	r.m = next
	r.verify()
}

func (r *tstatRig) raiseLower(mode tc.SetpointRaiseLowerModeEnum, amount int8) {
	r.t.Helper()
	r.m = r.m.raiseLower(mode, amount)
	wantStatus(r.t, "raise/lower", r.fixture.raiseLower(mode, amount), im.Success)
	r.verify()
}

// verify is tstat_utils.py:70 read_and_verify_all_attributes.
func (r *tstatRig) verify() {
	r.t.Helper()
	for _, a := range r.m.modelAttrs() {
		r.is(a, int64(*r.m.attr(a)))
	}
}

// TC_TSTAT_2_2.py steps 2a-2c (:308-:328), 8a-10d (:455-:506), 15a-18a (:629-:672) for COOL,
// HEAT+COOL and HEAT+COOL+AUTO.
func TestCHIPPythonCoolingSteps(t *testing.T) {
	for _, feat := range []tc.Feature{tc.FeatureCooling, heatCool, allAuto} {
		r := newRig(t, feat)
		start := r.m
		auto := feat&tc.FeatureAutoMode != 0
		heat := feat&tc.FeatureHeating != 0
		// 2a-2c OccupiedCoolingSetpoint
		r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.minCool+(r.m.maxCool-r.m.minCool)/2)
		r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.minCool-1)
		r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.maxCool+1)
		r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.maxCool)
		if auto {
			r.write(tc.AttributeOccupiedCoolingSetpoint, max(r.m.minCool, r.m.heatSP+r.m.deadBand))
		} else {
			r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.minCool)
		}
		// 8a-8c MinCoolSetpointLimit
		r.write(tc.AttributeMinCoolSetpointLimit, r.m.absMinCool+10)
		r.write(tc.AttributeMinCoolSetpointLimit, r.m.absMinCool-10)
		r.write(tc.AttributeMinCoolSetpointLimit, r.m.maxCool+10)
		r.write(tc.AttributeMinCoolSetpointLimit, r.m.maxCool)
		if auto {
			r.write(tc.AttributeMinCoolSetpointLimit, max(r.m.absMinCool, r.m.minHeat+r.m.deadBand))
		} else {
			r.write(tc.AttributeMinCoolSetpointLimit, r.m.absMinCool)
		}
		// 9a-9c MaxCoolSetpointLimit
		r.write(tc.AttributeMaxCoolSetpointLimit, r.m.absMaxCool-10)
		r.write(tc.AttributeMaxCoolSetpointLimit, r.m.minCool-10)
		r.write(tc.AttributeMaxCoolSetpointLimit, r.m.absMaxCool+10)
		r.write(tc.AttributeMaxCoolSetpointLimit, r.m.absMaxCool)
		r.write(tc.AttributeMaxCoolSetpointLimit, r.m.minCool)
		// 10a-10d back to the start limits
		if heat {
			r.write(tc.AttributeMinHeatSetpointLimit, start.minHeat)
			if auto {
				r.write(tc.AttributeMaxHeatSetpointLimit, start.maxCool-start.deadBand)
			} else {
				r.write(tc.AttributeMaxHeatSetpointLimit, start.maxHeat)
			}
		}
		r.write(tc.AttributeMinCoolSetpointLimit, start.absMinCool)
		r.write(tc.AttributeMaxCoolSetpointLimit, start.absMaxCool)
		// 15a-16a Cool -3/+3 °C; 13a, 14a, 17a, 18a Heat and Both
		r.write(tc.AttributeOccupiedCoolingSetpoint, start.coolSP)
		r.raiseLower(tc.SetpointRaiseLowerModeCool, -30)
		r.write(tc.AttributeOccupiedCoolingSetpoint, start.coolSP)
		r.raiseLower(tc.SetpointRaiseLowerModeCool, 30)
		if heat {
			r.write(tc.AttributeOccupiedCoolingSetpoint, start.coolSP)
			r.write(tc.AttributeOccupiedHeatingSetpoint, start.heatSP)
			r.raiseLower(tc.SetpointRaiseLowerModeHeat, -30)
			r.write(tc.AttributeOccupiedHeatingSetpoint, start.heatSP)
			r.raiseLower(tc.SetpointRaiseLowerModeHeat, 30)
			for _, amount := range []int8{-30, 30} {
				r.write(tc.AttributeOccupiedCoolingSetpoint, start.coolSP)
				r.write(tc.AttributeOccupiedHeatingSetpoint, start.heatSP)
				r.raiseLower(tc.SetpointRaiseLowerModeBoth, amount)
			}
		} else {
			// 13b: no HEAT, Heat is INVALID_COMMAND.
			wantStatus(t, "13b", r.fixture.raiseLower(tc.SetpointRaiseLowerModeHeat, -30), im.InvalidCommand)
		}
	}
}

// TC_TSTAT_2_2.py steps 6a-7c and 10a-10b (:408-:494) with AUTO: heat limit writes push the
// cool limits by the deadband (the heating-only steps are TestCHIPPythonHeatLimitWrites).
func TestCHIPPythonHeatLimitsAuto(t *testing.T) {
	r := newRig(t, allAuto)
	start := r.m
	r.write(tc.AttributeMinHeatSetpointLimit, r.m.absMinHeat+1)
	r.write(tc.AttributeMinHeatSetpointLimit, r.m.absMinHeat-1)
	r.write(tc.AttributeMinHeatSetpointLimit, r.m.absMaxHeat+1)
	r.write(tc.AttributeMinHeatSetpointLimit, r.m.maxHeat)
	r.write(tc.AttributeMinHeatSetpointLimit, r.m.absMinHeat)
	r.write(tc.AttributeMaxHeatSetpointLimit, r.m.absMinHeat+10)
	r.write(tc.AttributeMaxHeatSetpointLimit, r.m.absMaxHeat-10)
	r.write(tc.AttributeMaxHeatSetpointLimit, r.m.absMinHeat-10)
	r.write(tc.AttributeMaxHeatSetpointLimit, r.m.absMaxHeat+10)
	r.write(tc.AttributeMaxHeatSetpointLimit, r.m.absMaxHeat)
	r.write(tc.AttributeMinHeatSetpointLimit, start.minHeat)
	r.write(tc.AttributeMaxHeatSetpointLimit, start.maxCool-start.deadBand)
}

// TC_TSTAT_2_3.py (:68) steps 2, 4a and 5a: with AUTO, a heating setpoint written 0.01 °C
// into the deadband moves the cooling setpoint up by 0.01 °C, and the other way round.
func TestCHIPPythonTSTAT23(t *testing.T) {
	r := newRig(t, allAuto)
	f := r.fixture
	f.is(tc.AttributeMinSetpointDeadBand, 20) // step 2 reads it in 0.1 °C; the model uses × 10
	if r.m.coolSP <= min(r.m.maxCool, r.m.absMaxCool)-1 {
		oldCool := r.m.coolSP
		r.write(tc.AttributeOccupiedHeatingSetpoint, r.m.coolSP-r.m.deadBand+1) // 4a
		if r.m.coolSP != oldCool+1 {
			t.Fatalf("4a: cooling %d, want %d", r.m.coolSP, oldCool+1)
		}
	}
	if r.m.heatSP >= max(r.m.minHeat, r.m.absMinHeat)+1 {
		oldHeat := r.m.heatSP
		r.write(tc.AttributeOccupiedCoolingSetpoint, r.m.heatSP+r.m.deadBand-1) // 5a
		if r.m.heatSP != oldHeat-1 {
			t.Fatalf("5a: heating %d, want %d", r.m.heatSP, oldHeat-1)
		}
	}
	if !slices.Equal(f.setpts, []int16{2401, 2400}) || !slices.Equal(f.coolpts, []int16{2601, 2600}) {
		t.Fatalf("outputs heat %v cool %v", f.setpts, f.coolpts)
	}
}

// Every write and SetpointRaiseLower in a long pseudo-random sequence leaves the server
// where the model is, for each feature set (a differential check of the fix rules).
func TestModelRandomWalk(t *testing.T) {
	attrs := []tc.AttributeID{tc.AttributeOccupiedHeatingSetpoint, tc.AttributeOccupiedCoolingSetpoint,
		tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit,
		tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit}
	for _, feat := range []tc.Feature{tc.FeatureHeating, tc.FeatureCooling, heatCool, allAuto} {
		r := newRig(t, feat)
		x := uint32(feat) * 2654435761
		next := func(n uint32) uint32 { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x % n }
		served := r.m.modelAttrs()
		for i := 0; i < 5000; i++ {
			if next(5) == 0 {
				amount := int8(next(81)) - 40
				mode := tc.SetpointRaiseLowerModeEnum(next(3))
				if mode == tc.SetpointRaiseLowerModeHeat && !r.m.hasHeat || mode == tc.SetpointRaiseLowerModeCool && !r.m.hasCool {
					continue
				}
				r.raiseLower(mode, amount)
				continue
			}
			a := attrs[next(uint32(len(attrs)))]
			if !slices.Contains(served, a) {
				continue
			}
			r.write(a, int32(next(3000))+500) // 5.00..34.99 °C: inside and outside every limit
			if !r.m.valid() || !r.s.sp.valid() {
				t.Fatalf("features %#x step %d: invalid state", feat, i)
			}
		}
	}
}

// A write the fix cannot make valid is refused as a whole (Setpoints::Fix returns
// CONSTRAINT_ERROR, SaveSetpoints keeps nothing, no output). No sequence of writes from a
// valid state reached this in the random walks, so the state is built by hand: absolute
// limits that leave no room for the deadband.
func TestCHIPFixFailsAsAWhole(t *testing.T) {
	f := withFeatures(t, allAuto)
	f.s.sp.absHeat, f.s.sp.absCool = limits{2000, 2100}, limits{2000, 2100}
	f.s.sp.heatL, f.s.sp.coolL = f.s.sp.absHeat, f.s.sp.absCool
	f.s.sp.heatSP, f.s.sp.coolSP = 2000, 2100
	before := f.s.sp
	f.rec.Clear()
	wantStatus(t, "heat 2050", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2050), im.ConstraintError)
	wantStatus(t, "raise", f.raiseLower(tc.SetpointRaiseLowerModeBoth, 1), im.ConstraintError)
	if f.s.sp != before || len(f.setpts)+len(f.coolpts) != 0 || f.dirty(tc.AttributeOccupiedHeatingSetpoint) {
		t.Fatalf("a refused write changed something: %+v, outputs %v %v", f.s.sp, f.setpts, f.coolpts)
	}
}

func attributeIDs(s *Server) []uint32 {
	var out []uint32
	for _, a := range s.Info().Attributes {
		out = append(out, a.ID)
	}
	return out
}

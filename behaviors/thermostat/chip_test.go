package thermostat

// Ports of connectedhomeip src/app/clusters/thermostat-server/tests/TestThermostatCluster.cpp
// and TestThermostatSetpoints.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests), heating cases only, and of the setpoint rules
// TC_TSTAT_2_2.py checks with its model support_modules/tstat_utils.py (cert-python/). Each
// test names the CHIP test and line. CHIP's delegate getters are our attribute reads; its
// ClusterTester dirty list is the Recorder. CONFORMANCE.md lists what is not ported.

import (
	"errors"
	"slices"
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type fixture struct {
	t        *testing.T
	s        *Server
	env      *endpoint.Env
	rec      *et.Recorder
	setpts   []int16 // outputs
	coolpts  []int16
	modes    []tc.SystemModeEnum
	setptErr error
	coolErr  error
	modeErr  error
}

func newFixture(t *testing.T, cfg Config, store storage.Store) *fixture {
	t.Helper()
	env, _, rec := et.Env(store)
	f := &fixture{t: t, env: env, rec: rec}
	cfg.SetHeatingSetpoint = func(v int16) error { f.setpts = append(f.setpts, v); return f.setptErr }
	cfg.SetCoolingSetpoint = func(v int16) error { f.coolpts = append(f.coolpts, v); return f.coolErr }
	cfg.SetSystemMode = func(m tc.SystemModeEnum) error { f.modes = append(f.modes, m); return f.modeErr }
	s, err := New(env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	f.rec.Clear()
	f.setpts, f.coolpts, f.modes = nil, nil, nil // the start outputs (TestOutputsAtStart)
	return f
}

func heating(t *testing.T) *fixture { return newFixture(t, Config{RunningState: true}, nil) }

func (f *fixture) readInt(a tc.AttributeID) (int64, bool) {
	f.t.Helper()
	r, err := et.Read(f.s, uint32(a))
	if err != nil {
		f.t.Fatalf("read %#x: %v", a, err)
	}
	switch r.Kind() {
	case tlv.KindNull:
		return 0, false
	case tlv.KindUint:
		v, _ := r.Uint()
		return int64(v), true
	}
	v, err := r.Int()
	if err != nil {
		f.t.Fatal(err)
	}
	return v, true
}

func (f *fixture) is(a tc.AttributeID, want int64) {
	f.t.Helper()
	if v, ok := f.readInt(a); !ok || v != want {
		f.t.Fatalf("attribute %#x = %d (set %v), want %d", a, v, ok, want)
	}
}

func (f *fixture) writeInt(a tc.AttributeID, v int64) error {
	return et.Write(f.s, uint32(a), func(w *tlv.Writer, t tlv.Tag) { w.Int(t, v) })
}

func (f *fixture) writeUint(a tc.AttributeID, v uint64) error { return et.WriteUint(f.s, uint32(a), v) }

func (f *fixture) dirty(a tc.AttributeID) bool { return f.rec.Dirty(tc.ID, uint32(a)) }

func (f *fixture) raiseLower(mode tc.SetpointRaiseLowerModeEnum, amount int8) error {
	_, err := et.Invoke(f.s, uint32(tc.CommandSetpointRaiseLower), &tc.SetpointRaiseLowerRequest{Mode: mode, Amount: amount})
	return err
}

func wantStatus(t *testing.T, step string, err error, want im.Status) {
	t.Helper()
	var st im.Status
	switch {
	case err == nil:
		st = im.Success
	case !errors.As(err, &st):
		st = im.Failure // what the IM answers for a plain error
	}
	if st != want {
		t.Fatalf("%s: %v, want %v", step, st, want)
	}
}

// TestThermostatCluster.cpp:35 TestClusterRevisionAndFeatureMap (heating only).
func TestCHIPClusterRevisionAndFeatureMap(t *testing.T) {
	f := heating(t)
	if i := f.s.Info(); i.Revision != tc.Revision || i.FeatureMap != uint32(tc.FeatureHeating) {
		t.Fatalf("revision %d, features %#x", i.Revision, i.FeatureMap)
	}
}

// TestThermostatCluster.cpp:55 TestMandatoryAttributesInAttributeList; :81
// TestOptionalAttributesInAttributeList for ThermostatRunningState (the only optional one served
// besides the heat limits).
func TestCHIPAttributeList(t *testing.T) {
	f := heating(t)
	got := et.AttributeIDs(f.s)
	for _, a := range []tc.AttributeID{tc.AttributeLocalTemperature, tc.AttributeControlSequenceOfOperation,
		tc.AttributeSystemMode, tc.AttributeOccupiedHeatingSetpoint, tc.AttributeAbsMinHeatSetpointLimit,
		tc.AttributeAbsMaxHeatSetpointLimit, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit,
		tc.AttributeThermostatRunningState} {
		if !slices.Contains(got, uint32(a)) {
			t.Errorf("attribute %#x missing", a)
		}
	}
	for _, a := range []tc.AttributeID{tc.AttributeOccupiedCoolingSetpoint, tc.AttributeOutdoorTemperature,
		tc.AttributeUnoccupiedHeatingSetpoint, tc.AttributeMinSetpointDeadBand, tc.AttributeThermostatRunningMode} {
		if slices.Contains(got, uint32(a)) {
			t.Errorf("attribute %#x served", a)
		}
	}
	if got := et.CommandIDs(f.s); !slices.Equal(got, []uint32{uint32(tc.CommandSetpointRaiseLower)}) {
		t.Errorf("commands %v", got)
	}
	without := newFixture(t, Config{}, nil)
	if _, err := et.Read(without.s, uint32(tc.AttributeThermostatRunningState)); !errors.Is(err, im.UnsupportedAttribute) ||
		slices.Contains(et.AttributeIDs(without.s), uint32(tc.AttributeThermostatRunningState)) {
		t.Errorf("ThermostatRunningState served without Config.RunningState: %v", err)
	}
}

// TestThermostatCluster.cpp:110 TestLocalTemperatureNormalAndEvents (no events in 1.4.2).
func TestCHIPLocalTemperature(t *testing.T) {
	f := heating(t)
	if _, ok := f.readInt(tc.AttributeLocalTemperature); ok {
		t.Fatal("LocalTemperature not null before a reading")
	}
	if err := f.s.SetLocalTemperature(dm.NonNull[int16](2200)); err != nil {
		t.Fatal(err)
	}
	f.is(tc.AttributeLocalTemperature, 2200)
	if !f.dirty(tc.AttributeLocalTemperature) {
		t.Fatal("LocalTemperature not reported")
	}
	// The temperature type's range (Application Clusters 4.3; data model "temperature").
	wantStatus(t, "below absolute zero", f.s.SetLocalTemperature(dm.NonNull[int16](-27316)), im.ConstraintError)
	if err := f.s.SetLocalTemperature(dm.Null[int16]()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.readInt(tc.AttributeLocalTemperature); ok {
		t.Fatal("LocalTemperature not null")
	}
}

// TestThermostatCluster.cpp:178 TestSystemModeValidationAndEvents and :228
// TestSystemModeConstraintsWithoutFeatures, for a heating-only thermostat with modes Off and Heat.
func TestCHIPSystemMode(t *testing.T) {
	f := heating(t)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
	wantStatus(t, "Heat", f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat)), im.Success)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	if !f.dirty(tc.AttributeSystemMode) || !slices.Equal(f.modes, []tc.SystemModeEnum{tc.SystemModeHeat}) {
		t.Fatalf("dirty %v, outputs %v", f.dirty(tc.AttributeSystemMode), f.modes)
	}
	for _, m := range []tc.SystemModeEnum{tc.SystemModeCool, tc.SystemModePrecooling, tc.SystemModeAuto} {
		wantStatus(t, "no COOL/AUTO", f.writeUint(tc.AttributeSystemMode, uint64(m)), im.ConstraintError)
	}
	// CHIP accepts these with HEAT; this thermostat has only Off and Heat (CONFORMANCE.md).
	for _, m := range []tc.SystemModeEnum{tc.SystemModeEmergencyHeat, tc.SystemModeFanOnly, tc.SystemModeDry, tc.SystemModeSleep} {
		wantStatus(t, "unsupported mode", f.writeUint(tc.AttributeSystemMode, uint64(m)), im.ConstraintError)
	}
	wantStatus(t, "invalid enum", f.writeUint(tc.AttributeSystemMode, 0xFF), im.ConstraintError)
	wantStatus(t, "reserved 2", f.writeUint(tc.AttributeSystemMode, 2), im.ConstraintError)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	wantStatus(t, "Off", f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeOff)), im.Success)
	f.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
}

// TestThermostatCluster.cpp:294 TestControlSequenceOfOperation; the values of a
// heating-only thermostat follow TC_TSTAT_2_2.py step 12 (:548).
func TestCHIPControlSequenceOfOperation(t *testing.T) {
	f := heating(t)
	f.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationHeatingOnly))
	wantStatus(t, "HeatingWithReheat", f.writeUint(tc.AttributeControlSequenceOfOperation,
		uint64(tc.ControlSequenceOfOperationHeatingWithReheat)), im.Success)
	f.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationHeatingWithReheat))
	for _, v := range []uint64{0, 1, 4, 5, 6, 0xFF} {
		wantStatus(t, "cooling or invalid", f.writeUint(tc.AttributeControlSequenceOfOperation, v), im.ConstraintError)
	}
	f.rec.Clear()
	if err := f.s.SetControlSequenceOfOperation(tc.ControlSequenceOfOperationHeatingOnly); err != nil {
		t.Fatal(err)
	}
	if !f.dirty(tc.AttributeControlSequenceOfOperation) {
		t.Fatal("not reported")
	}
}

// TestThermostatCluster.cpp:316 TestThermostatRunningModeAndRunningState (RunningState; the
// running mode needs AUTO) and :376 TestRunningStateConstraintsWithoutFeatures.
func TestCHIPRunningState(t *testing.T) {
	f := heating(t)
	f.is(tc.AttributeThermostatRunningState, 0)
	if err := f.s.SetRunningState(tc.RelayStateHeat); err != nil {
		t.Fatal(err)
	}
	f.is(tc.AttributeThermostatRunningState, int64(tc.RelayStateHeat))
	if !f.dirty(tc.AttributeThermostatRunningState) {
		t.Fatal("not reported")
	}
	wantStatus(t, "Cool relay", f.s.SetRunningState(tc.RelayStateCool), im.ConstraintError)
	wantStatus(t, "Cool stage 2", f.s.SetRunningState(tc.RelayStateCoolStage2), im.ConstraintError)
	wantStatus(t, "reserved bit", f.s.SetRunningState(0x80), im.ConstraintError)
}

// TestThermostatSetpoints.cpp:194 TestOccupiedHeatingAndCoolingSetpointsAttributes (heating;
// no events in 1.4.2).
func TestCHIPOccupiedHeatingSetpoint(t *testing.T) {
	f := heating(t)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
	wantStatus(t, "write 2100", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2100), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2100)
	if !f.dirty(tc.AttributeOccupiedHeatingSetpoint) || !slices.Equal(f.setpts, []int16{2100}) {
		t.Fatalf("dirty %v, outputs %v", f.dirty(tc.AttributeOccupiedHeatingSetpoint), f.setpts)
	}
}

// TestThermostatSetpoints.cpp:265 TestAbsAndMinMaxLimitsAttributes (heating limits).
func TestCHIPAbsAndMinMaxLimits(t *testing.T) {
	f := heating(t)
	f.is(tc.AttributeAbsMinHeatSetpointLimit, 700)
	f.is(tc.AttributeAbsMaxHeatSetpointLimit, 3000)
	wantStatus(t, "AbsMin", f.writeInt(tc.AttributeAbsMinHeatSetpointLimit, 800), im.UnsupportedWrite)
	wantStatus(t, "AbsMax", f.writeInt(tc.AttributeAbsMaxHeatSetpointLimit, 2900), im.UnsupportedWrite)
	f.is(tc.AttributeMinHeatSetpointLimit, 700)
	wantStatus(t, "MinHeat 900", f.writeInt(tc.AttributeMinHeatSetpointLimit, 900), im.Success)
	f.is(tc.AttributeMinHeatSetpointLimit, 900)
	f.is(tc.AttributeMaxHeatSetpointLimit, 3000)
}

// TestThermostatSetpoints.cpp:321 TestSetpointRaiseLowerCommand (heating); Cool on a
// thermostat without COOL is INVALID_COMMAND (TC_TSTAT_2_2.py step 15b, :634).
func TestCHIPSetpointRaiseLower(t *testing.T) {
	f := heating(t)
	wantStatus(t, "Heat +10", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 10), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2100)
	wantStatus(t, "Heat -20", f.raiseLower(tc.SetpointRaiseLowerModeHeat, -20), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1900)
	wantStatus(t, "Cool +15", f.raiseLower(tc.SetpointRaiseLowerModeCool, 15), im.InvalidCommand)
	wantStatus(t, "Both +10", f.raiseLower(tc.SetpointRaiseLowerModeBoth, 10), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
	wantStatus(t, "mode 0x99", f.raiseLower(0x99, 10), im.InvalidCommand)
	if !slices.Equal(f.setpts, []int16{2100, 1900, 2000}) {
		t.Fatalf("outputs %v", f.setpts)
	}
	// tstat_utils.py:572 raise_lower: the result is clamped to the limits.
	wantStatus(t, "Heat +127", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 127), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000)
	wantStatus(t, "Heat -128 x3", errors.Join(f.raiseLower(tc.SetpointRaiseLowerModeHeat, -128),
		f.raiseLower(tc.SetpointRaiseLowerModeHeat, -128), f.raiseLower(tc.SetpointRaiseLowerModeHeat, -128)), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 700)
}

// TC_TSTAT_2_2.py steps 3a-3c (:333-:344) with tstat_utils.py:519 write: a setpoint outside
// the user limits is CONSTRAINT_ERROR and changes nothing; the limits themselves are accepted.
func TestCHIPPythonOccupiedHeatingSetpointWrites(t *testing.T) {
	f := heating(t)
	wantStatus(t, "3a middle", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 700+(3000-700)/2), im.Success)
	wantStatus(t, "3b below", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 699), im.ConstraintError)
	wantStatus(t, "3b above", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 3001), im.ConstraintError)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1850)
	wantStatus(t, "3c min", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 700), im.Success)
	wantStatus(t, "3c max", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 3000), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000)
	wantStatus(t, "wrong type", et.Write(f.s, uint32(tc.AttributeOccupiedHeatingSetpoint),
		func(w *tlv.Writer, t tlv.Tag) { w.Bool(t, true) }), im.InvalidDataType)
	wantStatus(t, "null", et.WriteNull(f.s, uint32(tc.AttributeOccupiedHeatingSetpoint)), im.InvalidDataType)
}

// TC_TSTAT_2_2.py steps 6a-7c (:408-:446) and 10a-10b (:490-:494) with tstat_utils.py:344 fix:
// a limit outside the absolute ones is CONSTRAINT_ERROR; a minimum above the maximum pulls the
// maximum along (and the other way round); the setpoint is clamped into the new limits.
func TestCHIPPythonHeatLimitWrites(t *testing.T) {
	f := heating(t)
	wantStatus(t, "6a", f.writeInt(tc.AttributeMinHeatSetpointLimit, 701), im.Success)
	wantStatus(t, "6b below abs", f.writeInt(tc.AttributeMinHeatSetpointLimit, 699), im.ConstraintError)
	wantStatus(t, "6b above abs", f.writeInt(tc.AttributeMinHeatSetpointLimit, 3001), im.ConstraintError)
	f.is(tc.AttributeMinHeatSetpointLimit, 701)
	wantStatus(t, "6c max", f.writeInt(tc.AttributeMinHeatSetpointLimit, 3000), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000) // clamped up from 2000
	wantStatus(t, "6c abs min", f.writeInt(tc.AttributeMinHeatSetpointLimit, 700), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000)

	wantStatus(t, "7a", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 710), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 710) // clamped down
	wantStatus(t, "7b abs max - 10", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2990), im.Success)
	wantStatus(t, "7b below abs min", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 690), im.ConstraintError)
	wantStatus(t, "7b above abs max", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 3010), im.ConstraintError)
	wantStatus(t, "7c abs max", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 3000), im.Success)

	// Crossing: the other limit follows (FixUserLimits).
	wantStatus(t, "min over max", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 1500), im.Success)
	wantStatus(t, "min over max", f.writeInt(tc.AttributeMinHeatSetpointLimit, 2000), im.Success)
	f.is(tc.AttributeMaxHeatSetpointLimit, 2000)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
	wantStatus(t, "max under min", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 1000), im.Success)
	f.is(tc.AttributeMinHeatSetpointLimit, 1000)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1000)
	if !slices.Equal(f.setpts, []int16{3000, 710, 2000, 1000}) {
		t.Fatalf("outputs %v", f.setpts)
	}
	// 10a, 10b: back to the start values.
	wantStatus(t, "10a", f.writeInt(tc.AttributeMinHeatSetpointLimit, 700), im.Success)
	wantStatus(t, "10b", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 3000), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1000)
}

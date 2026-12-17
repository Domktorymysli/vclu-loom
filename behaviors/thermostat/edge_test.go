package thermostat

// Edge cases beyond the ported tests: values at, just inside and just outside every limit,
// for writes and SetpointRaiseLower; limit ordering; stored values after a restart with
// other absolute limits; LocalTemperature null and its range; Reports outside the limits.
// Requirements are named by their spec section (CONFORMANCE.md, requirement table).

import (
	"errors"
	"slices"
	"testing"

	"github.com/Domktorymysli/vclu-loom/access"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

var errNoAnswer = errors.New("CLU: no answer")

// R-SP-RANGE (4.3 OccupiedHeatingSetpoint): a write must lie within
// MinHeatSetpointLimit..MaxHeatSetpointLimit; one step outside is CONSTRAINT_ERROR and
// neither changes the value nor reaches the output.
func TestEdgeSetpointWriteBoundaries(t *testing.T) {
	f := heating(t)
	wantStatus(t, "min 1000", f.writeInt(tc.AttributeMinHeatSetpointLimit, 1000), im.Success)
	wantStatus(t, "max 2500", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2500), im.Success)
	f.setpts = nil
	for _, c := range []struct {
		v    int64
		want im.Status
	}{
		{999, im.ConstraintError}, {1000, im.Success}, {1001, im.Success},
		{2499, im.Success}, {2500, im.Success}, {2501, im.ConstraintError},
		{700, im.ConstraintError}, {3000, im.ConstraintError}, // inside the absolute limits, outside the user ones
		{-27315, im.ConstraintError}, {32767, im.ConstraintError}, // the type's ends
		{-27316, im.ConstraintError}, {32768, im.ConstraintError}, {-32768, im.ConstraintError}, // beyond the type
	} {
		before := f.s.OccupiedHeatingSetpoint()
		err := f.writeInt(tc.AttributeOccupiedHeatingSetpoint, c.v)
		wantStatus(t, "write", err, c.want)
		if c.want != im.Success && f.s.OccupiedHeatingSetpoint() != before {
			t.Fatalf("%d refused but the setpoint moved to %d", c.v, f.s.OccupiedHeatingSetpoint())
		}
	}
	if !slices.Equal(f.setpts, []int16{1000, 1001, 2499, 2500}) {
		t.Fatalf("outputs %v", f.setpts)
	}
	// An unsigned encoding of a positive value is accepted; a large one is out of range.
	wantStatus(t, "uint 2000", f.writeUint(tc.AttributeOccupiedHeatingSetpoint, 2000), im.Success)
	wantStatus(t, "uint 40000", f.writeUint(tc.AttributeOccupiedHeatingSetpoint, 40000), im.ConstraintError)
	wantStatus(t, "uint huge", f.writeUint(tc.AttributeOccupiedHeatingSetpoint, 1<<63), im.ConstraintError)
	// Writing the current value: SUCCESS, nothing reported, no output.
	f.rec.Clear()
	f.setpts = nil
	wantStatus(t, "same", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2000), im.Success)
	if f.dirty(tc.AttributeOccupiedHeatingSetpoint) || len(f.setpts) != 0 {
		t.Fatal("an unchanged value was reported or sent")
	}
}

// R-SRL (4.3 SetpointRaiseLower): Amount is in 0.1 °C; the result is clamped to the user
// limits; a step that changes nothing sends nothing.
func TestEdgeRaiseLowerBoundaries(t *testing.T) {
	f := heating(t)
	_ = f.writeInt(tc.AttributeMinHeatSetpointLimit, 1000)
	_ = f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2500)
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2490)
	f.setpts = nil
	wantStatus(t, "+1 to max", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 1), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2500)
	wantStatus(t, "+1 at max", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 1), im.Success)
	wantStatus(t, "0", f.raiseLower(tc.SetpointRaiseLowerModeHeat, 0), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2500)
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 1010)
	wantStatus(t, "-1 to min", f.raiseLower(tc.SetpointRaiseLowerModeBoth, -1), im.Success)
	wantStatus(t, "-128 at min", f.raiseLower(tc.SetpointRaiseLowerModeHeat, -128), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 1000)
	if !slices.Equal(f.setpts, []int16{2500, 1010, 1000}) {
		t.Fatalf("outputs %v", f.setpts)
	}
	for _, m := range []tc.SetpointRaiseLowerModeEnum{tc.SetpointRaiseLowerModeCool, 3, 0xFF} {
		wantStatus(t, "mode", f.raiseLower(m, 1), im.InvalidCommand)
	}
	_, err := et.Invoke(f.s, uint32(tc.CommandSetpointRaiseLower), nil) // fields missing
	if err == nil {
		t.Fatal("SetpointRaiseLower without fields accepted")
	}
	_, err = et.Invoke(f.s, 0x01, nil) // SetWeeklySchedule: SCH not supported
	wantStatus(t, "SetWeeklySchedule", err, im.UnsupportedCommand)
}

// R-LIM (4.3 Min/MaxHeatSetpointLimit, AbsMin/AbsMax): user limits within the absolute ones,
// in order; equal limits are allowed; the setpoint follows.
func TestEdgeLimitOrdering(t *testing.T) {
	f := heating(t)
	wantStatus(t, "min = max", f.writeInt(tc.AttributeMinHeatSetpointLimit, 3000), im.Success)
	f.is(tc.AttributeMaxHeatSetpointLimit, 3000)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 3000)
	wantStatus(t, "max at abs min", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 700), im.Success)
	f.is(tc.AttributeMinHeatSetpointLimit, 700)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 700)
	for _, c := range []struct {
		a tc.AttributeID
		v int64
	}{
		{tc.AttributeMinHeatSetpointLimit, 699}, {tc.AttributeMinHeatSetpointLimit, 3001},
		{tc.AttributeMaxHeatSetpointLimit, 699}, {tc.AttributeMaxHeatSetpointLimit, 3001},
		{tc.AttributeMinHeatSetpointLimit, -27316}, {tc.AttributeMaxHeatSetpointLimit, 40000},
	} {
		wantStatus(t, "outside abs", f.writeInt(c.a, c.v), im.ConstraintError)
	}
	f.is(tc.AttributeMinHeatSetpointLimit, 700)
	f.is(tc.AttributeMaxHeatSetpointLimit, 700)
	wantStatus(t, "null", et.WriteNull(f.s, uint32(tc.AttributeMinHeatSetpointLimit)), im.InvalidDataType)
	// The fixed limits and the read-only attributes are not writable.
	for _, a := range []tc.AttributeID{tc.AttributeAbsMinHeatSetpointLimit, tc.AttributeAbsMaxHeatSetpointLimit,
		tc.AttributeLocalTemperature, tc.AttributeThermostatRunningState, tc.AttributeMinSetpointDeadBand} {
		wantStatus(t, "read-only", f.writeInt(a, 1000), im.UnsupportedWrite)
	}
}

// R-ACCESS (4.3 attribute and command tables): setpoint Operate; limits, SystemMode and
// ControlSequenceOfOperation Manage; the rest read-only; AbsMin/AbsMax fixed; nothing timed,
// nothing Changes Omitted; SetpointRaiseLower Operate.
func TestEdgeAccess(t *testing.T) {
	f := heating(t)
	want := map[tc.AttributeID]access.Privilege{
		tc.AttributeLocalTemperature: 0, tc.AttributeAbsMinHeatSetpointLimit: 0, tc.AttributeAbsMaxHeatSetpointLimit: 0,
		tc.AttributeOccupiedHeatingSetpoint: access.Operate, tc.AttributeMinHeatSetpointLimit: access.Manage,
		tc.AttributeMaxHeatSetpointLimit: access.Manage, tc.AttributeControlSequenceOfOperation: access.Manage,
		tc.AttributeSystemMode: access.Manage, tc.AttributeThermostatRunningState: 0,
	}
	for _, a := range f.s.Info().Attributes {
		w, ok := want[tc.AttributeID(a.ID)]
		if !ok || a.Write != w || a.Read != access.View || a.Timed || a.ChangesOmitted {
			t.Errorf("attribute %#x: %+v", a.ID, a)
		}
		fixed := a.ID == uint32(tc.AttributeAbsMinHeatSetpointLimit) || a.ID == uint32(tc.AttributeAbsMaxHeatSetpointLimit)
		if a.Fixed != fixed {
			t.Errorf("attribute %#x fixed %v", a.ID, a.Fixed)
		}
		delete(want, tc.AttributeID(a.ID))
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
	if c := f.s.Info().Accepted; len(c) != 1 || c[0].Privilege != access.Operate || c[0].Timed {
		t.Errorf("commands %+v", c)
	}
}

// Stored limits and setpoint come back after a restart; absolute limits narrowed by a new
// Config pull them inside, and unordered stored limits are put in order (matter.js
// ThermostatBehaviorTest "startup limit validation").
func TestEdgeRestart(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, Config{}, store)
	_ = f.writeInt(tc.AttributeMinHeatSetpointLimit, 1500)
	_ = f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2800)
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2700)
	_ = f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeHeat))
	_ = f.writeUint(tc.AttributeControlSequenceOfOperation, uint64(tc.ControlSequenceOfOperationHeatingWithReheat))
	f.s.Stop()

	same := newFixture(t, Config{}, store)
	same.is(tc.AttributeMinHeatSetpointLimit, 1500)
	same.is(tc.AttributeMaxHeatSetpointLimit, 2800)
	same.is(tc.AttributeOccupiedHeatingSetpoint, 2700)
	same.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	same.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationHeatingWithReheat))

	narrow := newFixture(t, Config{AbsMinHeat: 1800, AbsMaxHeat: 2500}, store)
	narrow.is(tc.AttributeMinHeatSetpointLimit, 1800)
	narrow.is(tc.AttributeMaxHeatSetpointLimit, 2500)
	narrow.is(tc.AttributeOccupiedHeatingSetpoint, 2500)

	// Garbage in the store (another length, values not of this thermostat) is ignored.
	bad := storage.NewMemory()
	b := newFixture(t, Config{}, bad)
	for _, a := range []tc.AttributeID{tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit} {
		_ = bad.Set(b.s.Key(uint32(a)), []byte{1, 2, 3})
	}
	_ = bad.Set(b.s.Key(uint32(tc.AttributeSystemMode)), []byte{byte(tc.SystemModeCool)})
	_ = bad.Set(b.s.Key(uint32(tc.AttributeControlSequenceOfOperation)), []byte{byte(tc.ControlSequenceOfOperationCoolingOnly)})
	g := newFixture(t, Config{}, bad)
	g.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
	g.is(tc.AttributeMinHeatSetpointLimit, 700)
	g.is(tc.AttributeSystemMode, int64(tc.SystemModeOff))
	g.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationHeatingOnly))

	// Unordered stored limits: the maximum is raised to the minimum.
	un := storage.NewMemory()
	u := newFixture(t, Config{}, un)
	_ = un.Set(u.s.Key(uint32(tc.AttributeMinHeatSetpointLimit)), []byte{0xD0, 0x07}) // 2000
	_ = un.Set(u.s.Key(uint32(tc.AttributeMaxHeatSetpointLimit)), []byte{0xDC, 0x05}) // 1500
	u = newFixture(t, Config{}, un)
	u.is(tc.AttributeMinHeatSetpointLimit, 2000)
	u.is(tc.AttributeMaxHeatSetpointLimit, 2000)
	u.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
}

// R-LT (4.3 LocalTemperature): null when there is no reading; a value is within
// -273.15 °C..327.67 °C; every change is reported (the attribute has no Q or C quality in 1.4.2).
func TestEdgeLocalTemperature(t *testing.T) {
	f := heating(t)
	r, err := et.Read(f.s, uint32(tc.AttributeLocalTemperature))
	if err != nil || r.Kind() != tlv.KindNull {
		t.Fatalf("before a reading: %v %v", r.Kind(), err)
	}
	for _, v := range []int16{-27315, 0, 32767} {
		f.rec.Clear()
		if err := f.s.ReportLocalTemperature(v); err != nil {
			t.Fatal(err)
		}
		f.is(tc.AttributeLocalTemperature, int64(v))
		if !f.dirty(tc.AttributeLocalTemperature) {
			t.Fatalf("%d not reported", v)
		}
	}
	_ = f.s.ReportLocalTemperature(-27316) // below absolute zero: dropped
	f.is(tc.AttributeLocalTemperature, 32767)
	f.rec.Clear()
	_ = f.s.ReportLocalTemperature(32767)
	if f.dirty(tc.AttributeLocalTemperature) {
		t.Fatal("an unchanged reading was reported")
	}
	_ = f.s.ReportLocalTemperatureUnknown()
	if v, ok := f.readInt(tc.AttributeLocalTemperature); ok || !f.dirty(tc.AttributeLocalTemperature) {
		t.Fatalf("null: %d %v", v, ok)
	}
	if f.s.LocalTemperature() != dm.Null[int16]() {
		t.Fatal("getter not null")
	}
}

// R-SP-RANGE for Reports: the device's own value outside the user (or absolute) limits is
// clamped, so the attribute keeps its constraint; the output is not called.
func TestEdgeReportOutsideLimits(t *testing.T) {
	f := heating(t)
	_ = f.writeInt(tc.AttributeMinHeatSetpointLimit, 1000)
	_ = f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2500)
	f.setpts = nil
	for _, c := range []struct{ in, want int16 }{
		{999, 1000}, {1000, 1000}, {2501, 2500}, {-27315, 1000}, {32767, 2500}, {1800, 1800},
	} {
		_ = f.s.ReportHeatingSetpoint(c.in)
		f.is(tc.AttributeOccupiedHeatingSetpoint, int64(c.want))
	}
	if len(f.setpts) != 0 {
		t.Fatalf("outputs %v", f.setpts)
	}
	// The clamped report is the confirmed value: a later failing write reverts to it.
	_ = f.s.ReportHeatingSetpoint(3000)
	f.setptErr = errNoAnswer
	_ = f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 1200)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2500)
	// SystemMode and running state reports outside this thermostat's values are dropped.
	_ = f.s.ReportSystemMode(tc.SystemModeHeat)
	for _, m := range []tc.SystemModeEnum{tc.SystemModeAuto, tc.SystemModeEmergencyHeat, 2, 0xFF} {
		_ = f.s.ReportSystemMode(m)
		f.is(tc.AttributeSystemMode, int64(tc.SystemModeHeat))
	}
}

// R-LIM with failing outputs: a limit write clamps the setpoint and drives it; when the
// device refuses it, the revert keeps the setpoint inside the new limits.
func TestEdgeLimitWriteFailedSetpoint(t *testing.T) {
	f := heating(t)
	f.setptErr = errNoAnswer
	_ = f.s.ReportHeatingSetpoint(2000)
	wantStatus(t, "min 2200", f.writeInt(tc.AttributeMinHeatSetpointLimit, 2200), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2200)
	_ = f.s.ReportHeatingSetpoint(2800)
	wantStatus(t, "max 2500", f.writeInt(tc.AttributeMaxHeatSetpointLimit, 2500), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2500)
	// A lower step from there lowers, never raises.
	_ = f.s.ReportHeatingSetpoint(2300)
	if err := f.raiseLower(tc.SetpointRaiseLowerModeHeat, -1); err == nil {
		t.Fatal("failing output answered SUCCESS")
	}
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2300)
}

// Each absolute limit left 0 takes its own default.
func TestConfigLimitDefaults(t *testing.T) {
	f := newFixture(t, Config{AbsMaxHeat: 2500}, nil)
	f.is(tc.AttributeAbsMinHeatSetpointLimit, DefaultAbsMinHeat)
	f.is(tc.AttributeAbsMaxHeatSetpointLimit, 2500)
	f = newFixture(t, Config{AbsMinHeat: 1000}, nil)
	f.is(tc.AttributeAbsMinHeatSetpointLimit, 1000)
	f.is(tc.AttributeAbsMaxHeatSetpointLimit, DefaultAbsMaxHeat)
}

package node_test

// A bridged air conditioner (Thermostat with heating, cooling and Auto) over the whole stack:
// the steps of Test_TC_TSTAT_2_1.yaml such a thermostat runs (PICS TSTAT.S.F00, F01, F05 and
// the cool limits), the deadband across writes and SetpointRaiseLower, SystemMode while the
// bridge answers late or fails, an unreachable device and a restart.

import (
	"errors"
	"slices"
	"testing"
	"time"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func newACRig(t *testing.T) *thermoRig {
	return newThermoRigWith(t, devices.ThermostatConfig{Auto: true, FanOnly: true, Dry: true, RunningState: true})
}

// Test_TC_TSTAT_2_1.yaml with AUTO and the cool attributes.
func TestYAMLThermostatAutoAttributes(t *testing.T) {
	r := newACRig(t)
	absMinCool := r.in("saved AbsMinCoolSetpointLimit (:45)", tc.AttributeAbsMinCoolSetpointLimit, -27315, 32767)
	db := r.in("saved MinSetpointDeadBand (:54)", tc.AttributeMinSetpointDeadBand, 0, 127)
	absMaxCool := r.in("saved AbsMaxCoolSetpointLimit (:63)", tc.AttributeAbsMaxCoolSetpointLimit, -27315, 32767)
	minCool := r.in("saved MinCoolSetpointLimit (:72)", tc.AttributeMinCoolSetpointLimit, -27315, 32767)
	maxCool := r.in("saved MaxCoolSetpointLimit (:81)", tc.AttributeMaxCoolSetpointLimit, -27315, 32767)
	cool := r.in("saved OccupiedCoolingSetpoint (:97)", tc.AttributeOccupiedCoolingSetpoint, -27315, 32767)
	r.in("step 5a (:179) AbsMinHeatSetpointLimit", tc.AttributeAbsMinHeatSetpointLimit, -32768, absMinCool-db)
	r.in("step 8 (:223) AbsMinCoolSetpointLimit", tc.AttributeAbsMinCoolSetpointLimit, -27315, 32767)
	r.in("step 9 (:234) AbsMaxCoolSetpointLimit", tc.AttributeAbsMaxCoolSetpointLimit, -27315, 32767)
	r.in("step 10a (:257) OccupiedCoolingSetpoint", tc.AttributeOccupiedCoolingSetpoint, minCool, maxCool)
	r.in("step 11a (:277) OccupiedHeatingSetpoint", tc.AttributeOccupiedHeatingSetpoint, absMinCool, cool-db)
	r.in("step 14a (:344) MinHeatSetpointLimit", tc.AttributeMinHeatSetpointLimit, 700, minCool-db)
	r.in("step 15b (:389) MaxHeatSetpointLimit", tc.AttributeMaxHeatSetpointLimit, 700, maxCool-db)
	r.in("step 16a (:399) MinCoolSetpointLimit", tc.AttributeMinCoolSetpointLimit, absMinCool, maxCool)
	r.in("step 17 (:419) MaxCoolSetpointLimit", tc.AttributeMaxCoolSetpointLimit, minCool, absMaxCool)
	r.in("step 18 (:429) MinSetpointDeadBand", tc.AttributeMinSetpointDeadBand, 0, 127)
	r.in("step 20 (:450) ControlSequenceOfOperation", tc.AttributeControlSequenceOfOperation, 4, 5)
	r.in("step 21 (:461) SystemMode", tc.AttributeSystemMode, 0, 9)
	r.in("step 25 (:510) ThermostatRunningState", tc.AttributeThermostatRunningState, 0, 127)
}

// Over the wire: a cooling write within the deadband pushes the heating setpoint; both
// callbacks run (the pushed value too); SetpointRaiseLower Both is answered after both.
func TestThermostatDeadbandOverTheWire(t *testing.T) {
	r := newACRig(t)
	r.ok("cool 2100", r.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2100))
	if len(r.work) == 0 || len(r.coolpts)+len(r.setpts) != 0 {
		t.Fatalf("callbacks ran before the queue: %v %v", r.coolpts, r.setpts)
	}
	r.run()
	if !slices.Equal(r.coolpts, []int16{2100}) || !slices.Equal(r.setpts, []int16{1900}) {
		t.Fatalf("outputs cool %v heat %v", r.coolpts, r.setpts)
	}
	r.in("heating pushed", tc.AttributeOccupiedHeatingSetpoint, 1900, 1900)
	if st := r.writeInt(tc.AttributeOccupiedCoolingSetpoint, 3300); st != im.ConstraintError || len(r.work) != 0 {
		t.Fatalf("above MaxCool: %v, %d callbacks", st, len(r.work))
	}
	c := r.raiseLower(tc.SetpointRaiseLowerModeBoth, 20)
	if len(c.Got) != 0 {
		t.Fatal("answered before the callbacks")
	}
	r.run()
	if st := callStatus(t, c); st != im.Success || r.th.Thermostat.OccupiedHeatingSetpoint() != 2100 ||
		r.th.Thermostat.OccupiedCoolingSetpoint() != 2300 {
		t.Fatalf("%v, heat %d cool %d", st, r.th.Thermostat.OccupiedHeatingSetpoint(), r.th.Thermostat.OccupiedCoolingSetpoint())
	}
	r.noLeaks(c)
	r.coolErr = errors.New("CLU: no answer")
	c = r.raiseLower(tc.SetpointRaiseLowerModeCool, 10)
	r.run()
	if st := callStatus(t, c); st != im.Failure || r.th.Thermostat.OccupiedCoolingSetpoint() != 2300 {
		t.Fatalf("%v, cool %d (want FAILURE and the revert)", st, r.th.Thermostat.OccupiedCoolingSetpoint())
	}
	r.noLeaks(c)
}

// SystemMode of an air conditioner while the bridge answers late or fails: the latest mode
// reaches the device; a failure restores the last confirmed one and a subscriber sees both.
func TestThermostatCoolModeLateAndFailing(t *testing.T) {
	r := newACRig(t)
	sub := r.subscribe(0, 60, attr(2, tc.ID, uint32(tc.AttributeSystemMode)))
	sub.take()
	for _, m := range []tc.SystemModeEnum{tc.SystemModeCool, tc.SystemModeDry, tc.SystemModeAuto} {
		r.ok("mode", r.write(tc.AttributeSystemMode, modeTLV(m)))
	}
	r.run()
	if !slices.Equal(r.modes, []tc.SystemModeEnum{tc.SystemModeAuto}) {
		t.Fatalf("device got %v, want only the latest (Auto)", r.modes)
	}
	r.wait(time.Second)
	sub.take()
	r.modeErr = errors.New("CLU: no answer")
	r.ok("FanOnly", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeFanOnly)))
	r.wait(time.Second)
	r.run()
	r.wait(time.Second)
	if got := modeValues(t, attrReports(sub.take())); !slices.Equal(got, []uint64{uint64(tc.SystemModeFanOnly), uint64(tc.SystemModeAuto)}) {
		t.Fatalf("subscriber saw %v, want FanOnly then the revert to Auto", got)
	}
	if st := r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeSleep)); st != im.ConstraintError {
		t.Fatalf("Sleep: %v", st)
	}
}

// An unreachable air conditioner: cooling writes, mode writes and SetpointRaiseLower get
// FAILURE at once without a callback.
func TestThermostatCoolUnreachable(t *testing.T) {
	r := newACRig(t)
	_ = r.br.SetReachable(thermoUID, false)
	r.run()
	for name, st := range map[string]im.Status{
		"cool":     r.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2400),
		"max cool": r.writeInt(tc.AttributeMaxCoolSetpointLimit, 3000),
		"mode":     r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeCool)),
	} {
		if st != im.Failure {
			t.Fatalf("%s: %v", name, st)
		}
	}
	c := r.raiseLower(tc.SetpointRaiseLowerModeCool, 5)
	if st := callStatus(t, c); st != im.Failure {
		t.Fatalf("SetpointRaiseLower: %v", st)
	}
	r.noLeaks(c)
	if len(r.coolpts)+len(r.setpts)+len(r.modes) != 0 || r.attr(tc.AttributeOccupiedCoolingSetpoint).Int != 2600 {
		t.Fatalf("callbacks %v %v %v", r.coolpts, r.setpts, r.modes)
	}
	_ = r.th.Thermostat.ReportCoolingSetpoint(2450)
	_ = r.th.Thermostat.ReportCooling(true)
	r.run()
	r.in("reported cooling", tc.AttributeOccupiedCoolingSetpoint, 2450, 2450)
	r.in("cooling relay", tc.AttributeThermostatRunningState, int64(tc.RelayStateCool), int64(tc.RelayStateCool))
}

// A restart keeps the air conditioner's endpoint and stored values (cooling setpoint and
// limits, Auto) and drives nothing (bridged).
func TestThermostatCoolRestart(t *testing.T) {
	r := newACRig(t)
	r.ok("cool", r.writeInt(tc.AttributeOccupiedCoolingSetpoint, 2350))
	r.ok("max cool", r.writeInt(tc.AttributeMaxCoolSetpointLimit, 3000))
	r.ok("mode", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeAuto)))
	r.run()
	ep := r.th.ID
	r.devN.Close()
	_ = r.conn.Close()
	r.setpts, r.coolpts, r.modes = nil, nil, nil
	r.start()
	r.run()
	r.connect()
	if r.th.ID != ep {
		t.Fatalf("endpoint %d after the restart, was %d", r.th.ID, ep)
	}
	if len(r.setpts)+len(r.coolpts)+len(r.modes) != 0 {
		t.Fatalf("a bridged restart drove outputs: %v %v %v", r.setpts, r.coolpts, r.modes)
	}
	r.in("cool", tc.AttributeOccupiedCoolingSetpoint, 2350, 2350)
	r.in("max cool", tc.AttributeMaxCoolSetpointLimit, 3000, 3000)
	r.in("max heat (deadband)", tc.AttributeMaxHeatSetpointLimit, 2800, 2800)
	r.in("mode", tc.AttributeSystemMode, int64(tc.SystemModeAuto), int64(tc.SystemModeAuto))
	if v := r.attr(tc.AttributeMinSetpointDeadBand); v.Kind != tlv.KindInt || v.Int != 20 {
		t.Fatalf("MinSetpointDeadBand %+v", v)
	}
}

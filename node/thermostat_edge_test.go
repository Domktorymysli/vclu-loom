package node_test

// Edge cases of a bridged Thermostat over the whole stack: SystemMode while the bridge
// answers late or fails (with a subscriber), an unreachable device, a restart, and
// LocalTemperature null versus a value.

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// modeValues lists the SystemMode values in reports.
func modeValues(t *testing.T, reps []im.AttributeReport) []uint64 {
	var out []uint64
	for _, a := range reps {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == tc.ID && a.Data.Path.Attribute.Or(0) == uint32(tc.AttributeSystemMode) {
			out = append(out, value(t, a).Uint)
		}
	}
	return out
}

func modeTLV(m tc.SystemModeEnum) func(w *tlv.Writer, t tlv.Tag) {
	return func(w *tlv.Writer, t tlv.Tag) { w.Uint(t, uint64(m)) }
}

// SystemMode while the bridge answers late or fails: writes are answered at once; two
// writes before the callback runs reach the device as the latest only; a failed callback
// restores the last confirmed mode, and a subscriber sees the change and the revert.
func TestThermostatModeLateAndFailing(t *testing.T) {
	r := newThermoRig(t)
	sub := r.subscribe(0, 60, attr(2, tc.ID, uint32(tc.AttributeSystemMode)))
	sub.take()
	r.ok("Heat", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeHeat)))
	r.ok("Off", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeOff)))
	if len(r.modes) != 0 {
		t.Fatalf("callback ran before the queue: %v", r.modes)
	}
	r.run()
	if !slices.Equal(r.modes, []tc.SystemModeEnum{tc.SystemModeOff}) {
		t.Fatalf("device got %v, want only the latest (Off)", r.modes)
	}
	r.wait(time.Second)
	sub.take()

	r.modeErr = errors.New("CLU: no answer")
	r.ok("Heat", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeHeat)))
	r.wait(time.Second)
	r.run()
	r.wait(time.Second)
	if got := modeValues(t, attrReports(sub.take())); !slices.Equal(got, []uint64{uint64(tc.SystemModeHeat), uint64(tc.SystemModeOff)}) {
		t.Fatalf("subscriber saw %v, want Heat then the revert to Off", got)
	}
	if m := r.th.Thermostat.SystemMode(); m != tc.SystemModeOff {
		t.Fatalf("mode %d after the failure", m)
	}
}

// A bridged thermostat the bridge cannot reach: writes and SetpointRaiseLower get FAILURE
// at once without a callback; reads and the application's Reports still work.
func TestThermostatUnreachable(t *testing.T) {
	r := newThermoRig(t)
	if err := r.br.SetReachable(thermoUID, false); err != nil {
		t.Fatal(err)
	}
	r.run()
	if st := r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2200); st != im.Failure {
		t.Fatalf("write: %v", st)
	}
	if st := r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeHeat)); st != im.Failure {
		t.Fatalf("write SystemMode: %v", st)
	}
	c := r.raiseLower(tc.SetpointRaiseLowerModeHeat, 5)
	if st := callStatus(t, c); st != im.Failure {
		t.Fatalf("SetpointRaiseLower: %v", st)
	}
	r.noLeaks(c)
	if len(r.setpts) != 0 || len(r.modes) != 0 || r.attr(tc.AttributeOccupiedHeatingSetpoint).Int != 2000 {
		t.Fatalf("callbacks %v %v, setpoint %d", r.setpts, r.modes, r.attr(tc.AttributeOccupiedHeatingSetpoint).Int)
	}
	_ = r.th.Thermostat.ReportLocalTemperature(1900)
	r.run()
	if v := r.attr(tc.AttributeLocalTemperature); v.Int != 1900 {
		t.Fatalf("LocalTemperature %+v", v)
	}
	_ = r.br.SetReachable(thermoUID, true)
	r.run()
	r.ok("reachable again", r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2200))
	r.run()
	if !slices.Equal(r.setpts, []int16{2200}) {
		t.Fatalf("outputs %v", r.setpts)
	}
}

// A restart keeps the thermostat's endpoint and its stored values (setpoint, limits,
// SystemMode) and drives no output (bridged); LocalTemperature is null until a Report.
func TestThermostatRestart(t *testing.T) {
	r := newThermoRig(t)
	r.ok("setpoint", r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2250))
	r.ok("min", r.writeInt(tc.AttributeMinHeatSetpointLimit, 1200))
	r.ok("mode", r.write(tc.AttributeSystemMode, modeTLV(tc.SystemModeHeat)))
	_ = r.th.Thermostat.ReportLocalTemperature(2100)
	r.run()
	ep := r.th.ID
	r.devN.Close()
	_ = r.conn.Close()
	r.setpts, r.modes = nil, nil
	r.start()
	r.run()
	r.connect()
	if r.th.ID != ep || ep != 2 {
		t.Fatalf("endpoint %d after the restart, was %d", r.th.ID, ep)
	}
	if len(r.setpts) != 0 || len(r.modes) != 0 {
		t.Fatalf("a bridged restart drove outputs: %v %v", r.setpts, r.modes)
	}
	r.in("setpoint", tc.AttributeOccupiedHeatingSetpoint, 2250, 2250)
	r.in("min", tc.AttributeMinHeatSetpointLimit, 1200, 1200)
	r.in("mode", tc.AttributeSystemMode, int64(tc.SystemModeHeat), int64(tc.SystemModeHeat))
	if v := r.attr(tc.AttributeLocalTemperature); v.Kind != tlv.KindNull {
		t.Fatalf("LocalTemperature %+v after the restart, want null", v)
	}
}

// LocalTemperature over the wire: null, a value, null again, each reported to a subscriber.
// An attribute the thermostat does not serve (MinSetpointDeadBand: no AUTO) is
// UNSUPPORTED_ATTRIBUTE for reads and writes.
func TestThermostatLocalTemperatureNull(t *testing.T) {
	r := newThermoRig(t)
	if v := r.attr(tc.AttributeLocalTemperature); v.Kind != tlv.KindNull {
		t.Fatalf("before a reading: %+v", v)
	}
	sub := r.subscribe(0, 60, attr(2, tc.ID, uint32(tc.AttributeLocalTemperature)))
	sub.take()
	_ = r.th.Thermostat.ReportLocalTemperature(-500)
	r.run()
	r.wait(time.Second)
	_ = r.th.Thermostat.ReportLocalTemperatureUnknown()
	r.run()
	r.wait(time.Second)
	var got []string
	for _, a := range attrReports(sub.take()) {
		if v := value(t, a); v.Kind == tlv.KindNull {
			got = append(got, "null")
		} else {
			got = append(got, strconv.FormatInt(v.Int, 10))
		}
	}
	if !slices.Equal(got, []string{"-500", "null"}) {
		t.Fatalf("reports %v", got)
	}
	b, _ := im.ReadRequest{AttributeRequests: []im.AttributePath{attr(2, tc.ID, uint32(tc.AttributeMinSetpointDeadBand))}, FabricFiltered: true}.Encode()
	c := r.ctrl.Request(r.cs, im.OpReadRequest, b)
	r.w.Net.Flush()
	c.Close()
	r.w.Net.Flush()
	reps := attrReports(c.Reports())
	if len(reps) != 1 || reps[0].Status == nil || reps[0].Status.Status.Status != im.UnsupportedAttribute {
		t.Fatalf("MinSetpointDeadBand: %+v", reps)
	}
	if st := r.writeInt(tc.AttributeMinSetpointDeadBand, 20); st != im.UnsupportedAttribute {
		t.Fatalf("write MinSetpointDeadBand: %v", st)
	}
}

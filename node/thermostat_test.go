package node_test

// A bridged Thermostat (heating) over the whole stack in memory: the steps of
// Test_TC_TSTAT_2_1.yaml (commit 3e201930, third_party/connectedhomeip/cert-yaml) a
// heating-only thermostat runs (PICS TSTAT.S.F00, not F01, F02, F05), each naming its line,
// and the answers to writes and SetpointRaiseLower around the application's callbacks.

import (
	"errors"
	"slices"
	"testing"

	"github.com/Domktorymysli/vclu-loom/bridge"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const thermoUID = "CLU212345678.THE0001"

// thermoRig has one bridged thermostat (endpoint 2) whose callbacks wait in a queue.
type thermoRig struct {
	*slowRig
	br       *bridge.Bridge
	th       *devices.Thermostat
	setpts   []int16
	coolpts  []int16
	modes    []tc.SystemModeEnum
	setptErr error
	coolErr  error
	modeErr  error
}

// newThermoRig builds the node; its setup runs again at each restart (rig.start).
func newThermoRig(t *testing.T) *thermoRig {
	return newThermoRigWith(t, devices.ThermostatConfig{RunningState: true})
}

// newThermoRigWith builds the node with a thermostat of cfg (callbacks set here).
func newThermoRigWith(t *testing.T, cfg devices.ThermostatConfig) *thermoRig {
	r := &thermoRig{slowRig: &slowRig{lightRig: &lightRig{}}}
	l := r.lightRig
	l.rig = newRigWith(t, func(n *node.Node) {
		var err error
		if r.br, err = bridge.New(n, bridge.Config{}); err != nil {
			t.Fatal(err)
		}
		env, err := r.br.Env(thermoUID)
		if err != nil {
			t.Fatal(err)
		}
		env.Go = func(f func()) { r.work = append(r.work, f) }
		env.Post = inline
		cfg.SetHeatingSetpoint = func(v int16) error { r.setpts = append(r.setpts, v); return r.setptErr }
		cfg.SetCoolingSetpoint = func(v int16) error { r.coolpts = append(r.coolpts, v); return r.coolErr }
		cfg.SetSystemMode = func(m tc.SystemModeEnum) error { r.modes = append(r.modes, m); return r.modeErr }
		r.th, err = devices.NewThermostat(env, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.br.Add(bridge.Device{UniqueID: thermoUID, Name: "Living room"}, r.th.Endpoint); err != nil {
			t.Fatal(err)
		}
	})
	r.run()
	r.cs = r.commissioned()
	return r
}

func (r *thermoRig) attr(a tc.AttributeID) tlv.Value { return r.get(2, tc.ID, uint32(a)) }

// in checks a signed (or unsigned) attribute is within lo..hi.
func (r *thermoRig) in(step string, a tc.AttributeID, lo, hi int64) int64 {
	r.t.Helper()
	v := r.attr(a)
	x := v.Int
	if v.Kind == tlv.KindUint {
		x = int64(v.Uint)
	} else if v.Kind != tlv.KindInt {
		r.t.Fatalf("%s: %+v", step, v)
	}
	if x < lo || x > hi {
		r.t.Fatalf("%s: %d not in %d..%d", step, x, lo, hi)
	}
	return x
}

// write writes a signed or unsigned value to the thermostat and returns the status.
func (r *thermoRig) write(a tc.AttributeID, put func(w *tlv.Writer, t tlv.Tag)) im.Status {
	r.t.Helper()
	w := tlv.NewWriter()
	put(w, tlv.Anonymous())
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(2, tc.ID, uint32(a)), Data: data}}}.Encode()
	c := r.ctrl.Request(r.cs, im.OpWriteRequest, b)
	r.w.Net.Flush()
	m := c.Last()
	c.Close()
	r.w.Net.Flush()
	resp, err := im.DecodeWriteResponse(m.Payload)
	if err != nil || len(resp.WriteResponses) != 1 {
		r.t.Fatalf("%+v %v", resp, err)
	}
	return resp.WriteResponses[0].Status.Status
}

func (r *thermoRig) writeInt(a tc.AttributeID, v int64) im.Status {
	return r.write(a, func(w *tlv.Writer, t tlv.Tag) { w.Int(t, v) })
}

// raiseLower sends SetpointRaiseLower without waiting for the response.
func (r *thermoRig) raiseLower(mode tc.SetpointRaiseLowerModeEnum, amount int8) *stacktest.Call {
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(2, tc.ID, uint32(tc.CommandSetpointRaiseLower)),
		Fields: encode(r.t, &tc.SetpointRaiseLowerRequest{Mode: mode, Amount: amount})}}}
	b, _ := req.Encode()
	c := r.ctrl.Request(r.cs, im.OpInvokeRequest, b)
	r.w.Net.Flush()
	return c
}

// Test_TC_TSTAT_2_1.yaml, the steps of a heating-only thermostat with every heat limit.
func TestYAMLThermostatAttributes(t *testing.T) {
	r := newThermoRig(t)
	if err := r.th.Thermostat.ReportLocalTemperature(2134); err != nil {
		t.Fatal(err)
	}
	r.run() // the hand-off to the loop goes through Env.Go
	if v := r.attr(tc.AttributeLocalTemperature); v.Kind != tlv.KindInt || v.Int != 2134 {
		t.Fatalf("LocalTemperature %+v", v)
	}
	r.in("step 2 (:150) LocalTemperature", tc.AttributeLocalTemperature, -27315, 32767)
	absMin := r.in("step 6a (:201) AbsMinHeatSetpointLimit", tc.AttributeAbsMinHeatSetpointLimit, -27315, 32767)
	absMax := r.in("step 6b (:212) AbsMaxHeatSetpointLimit", tc.AttributeAbsMaxHeatSetpointLimit, -27315, 32767)
	r.in("step 11b (:289) OccupiedHeatingSetpoint", tc.AttributeOccupiedHeatingSetpoint, 700, 3000)
	maxHeat := r.in("saved MaxHeatSetpointLimit (:90)", tc.AttributeMaxHeatSetpointLimit, -27315, 32767)
	r.in("step 14b (:355) MinHeatSetpointLimit", tc.AttributeMinHeatSetpointLimit, absMin, maxHeat)
	r.in("step 15a (:379) MaxHeatSetpointLimit", tc.AttributeMaxHeatSetpointLimit, 700, 3000)
	if absMin != 700 || absMax != 3000 {
		t.Fatalf("absolute limits %d..%d", absMin, absMax)
	}
	r.in("step 20 (:450) ControlSequenceOfOperation", tc.AttributeControlSequenceOfOperation, 0, 5)
	r.in("step 21 (:461) SystemMode", tc.AttributeSystemMode, 0, 9)
	r.in("step 25 (:510) ThermostatRunningState", tc.AttributeThermostatRunningState, 0, 127)
}

// A write is answered at once (the IM holds only invoke responses); out of the limits it
// is CONSTRAINT_ERROR without a callback; a failed callback reverts the setpoint.
func TestThermostatWrite(t *testing.T) {
	r := newThermoRig(t)
	if st := r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2250); st != im.Success || len(r.work) != 1 {
		t.Fatalf("%v, %d callbacks queued", st, len(r.work))
	}
	r.run()
	if !slices.Equal(r.setpts, []int16{2250}) || r.attr(tc.AttributeOccupiedHeatingSetpoint).Int != 2250 {
		t.Fatalf("outputs %v", r.setpts)
	}
	if st := r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 3100); st != im.ConstraintError || len(r.work) != 0 {
		t.Fatalf("%v, %d callbacks queued", st, len(r.work))
	}
	if st := r.write(tc.AttributeSystemMode, func(w *tlv.Writer, t tlv.Tag) { w.Uint(t, uint64(tc.SystemModeHeat)) }); st != im.Success {
		t.Fatalf("SystemMode Heat: %v", st)
	}
	if st := r.write(tc.AttributeSystemMode, func(w *tlv.Writer, t tlv.Tag) { w.Uint(t, uint64(tc.SystemModeCool)) }); st != im.ConstraintError {
		t.Fatalf("SystemMode Cool: %v", st)
	}
	r.setptErr = errors.New("CLU: no answer")
	if st := r.writeInt(tc.AttributeOccupiedHeatingSetpoint, 1800); st != im.Success {
		t.Fatalf("%v", st)
	}
	r.run()
	if v := r.attr(tc.AttributeOccupiedHeatingSetpoint).Int; v != 2250 || !slices.Equal(r.modes, []tc.SystemModeEnum{tc.SystemModeHeat}) {
		t.Fatalf("setpoint %d after the failed callback, modes %v", v, r.modes)
	}
	r.noLeaks()
}

// SetpointRaiseLower is answered after the callback: SUCCESS, or FAILURE and the revert.
func TestThermostatRaiseLowerDeferred(t *testing.T) {
	r := newThermoRig(t)
	c := r.raiseLower(tc.SetpointRaiseLowerModeHeat, 15)
	if len(c.Got) != 0 || r.devN.PendingInvokes() != 1 {
		t.Fatalf("answered before the callback (%d messages)", len(c.Got))
	}
	r.run()
	if st := callStatus(t, c); st != im.Success || r.th.Thermostat.OccupiedHeatingSetpoint() != 2150 {
		t.Fatalf("%v, setpoint %d", st, r.th.Thermostat.OccupiedHeatingSetpoint())
	}
	r.noLeaks(c)

	r.setptErr = errors.New("CLU: no answer")
	c = r.raiseLower(tc.SetpointRaiseLowerModeBoth, -10)
	r.run()
	if st := callStatus(t, c); st != im.Failure || r.th.Thermostat.OccupiedHeatingSetpoint() != 2150 {
		t.Fatalf("%v, setpoint %d (want FAILURE and the revert)", st, r.th.Thermostat.OccupiedHeatingSetpoint())
	}
	r.noLeaks(c)

	c = r.raiseLower(tc.SetpointRaiseLowerModeCool, 10)
	if st := callStatus(t, c); st != im.InvalidCommand {
		t.Fatalf("Cool: %v", st)
	}
	r.noLeaks(c)
}

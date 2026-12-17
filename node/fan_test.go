package node_test

// A bridged Fan over the whole stack: the attribute checks of TC_FAN_2_1 and
// Test_TC_FAN_2_2.yaml (third_party/connectedhomeip/cert-yaml), writes and Step answered as
// docs/notes/app-api.md says, failures reverted where subscribers see it, an unreachable
// fan, and a restart.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/fancontrol"
	"github.com/Domktorymysli/vclu-loom/bridge"
	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const fanUID = "CLU212345678.AOU0001"

type fanRig struct {
	*slowRig
	br     *bridge.Bridge
	fan    *devices.Fan
	ep     uint16
	sent   []fancontrol.Setting
	fanErr error
}

// newFanRig bridges a Fan (Off/Low/Med/High/Auto, SpeedMax 10, Step) whose callbacks wait
// until run; the application reports the fan off once it is added.
func newFanRig(t *testing.T) *fanRig {
	f := &fanRig{slowRig: &slowRig{lightRig: &lightRig{}}}
	f.rig = newRigWith(t, f.setup)
	f.run()
	f.cs = f.commissioned()
	return f
}

func (f *fanRig) setup(n *node.Node) {
	var err error
	if f.br, err = bridge.New(n, bridge.Config{}); err != nil {
		f.t.Fatal(err)
	}
	env, err := f.br.Env(fanUID)
	if err != nil {
		f.t.Fatal(err)
	}
	env.Go = func(fn func()) { f.work = append(f.work, fn) }
	env.Post = inline
	f.fan = devices.NewFan(env, devices.FanConfig{Sequence: fc.FanModeSequenceOffLowMedHighAuto, SpeedMax: 10, Step: true,
		SetFan: func(v fancontrol.Setting) error { f.sent = append(f.sent, v); return f.fanErr }})
	if _, err := f.br.Add(bridge.Device{UniqueID: fanUID, Name: "Bathroom fan"}, f.fan.Endpoint); err != nil {
		f.t.Fatal(err)
	}
	f.ep = f.fan.ID
}

func (f *fanRig) attr(a fc.AttributeID) uint64 { return f.get(f.ep, fc.ID, uint32(a)).Uint }

func (f *fanRig) isNull(a fc.AttributeID) bool {
	return f.get(f.ep, fc.ID, uint32(a)).Kind == tlv.KindNull
}

// set writes an unsigned value or null to a Fan Control attribute.
func (f *fanRig) set(a fc.AttributeID, v dm.Nullable[uint64]) im.Status {
	f.t.Helper()
	w := tlv.NewWriter()
	if x, ok := v.Get(); ok {
		w.Uint(tlv.Anonymous(), x)
	} else {
		w.Null(tlv.Anonymous())
	}
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(f.ep, fc.ID, uint32(a)), Data: data}}}.Encode()
	c := f.ctrl.Request(f.cs, im.OpWriteRequest, b)
	f.w.Net.Flush()
	m := c.Last()
	c.Close()
	f.w.Net.Flush()
	resp, err := im.DecodeWriteResponse(m.Payload)
	if err != nil || len(resp.WriteResponses) != 1 {
		f.t.Fatalf("%+v %v", resp, err)
	}
	return resp.WriteResponses[0].Status.Status
}

// step sends Step without waiting for the response.
func (f *fanRig) step(dir fc.StepDirectionEnum) *stacktest.Call {
	f.t.Helper()
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(f.ep, fc.ID, uint32(fc.CommandStep)),
		Fields: encode(f.t, &fc.StepRequest{Direction: dir})}}}
	b, _ := req.Encode()
	c := f.ctrl.Request(f.cs, im.OpInvokeRequest, b)
	f.w.Net.Flush()
	return c
}

// fanValues returns the reported values of one Fan Control attribute, in order.
func fanValues(t *testing.T, reps []im.AttributeReport, a fc.AttributeID) []uint64 {
	var out []uint64
	for _, r := range reps {
		if r.Data != nil && r.Data.Path.Cluster.Or(0) == fc.ID && r.Data.Path.Attribute.Or(0xFFFF) == uint32(a) {
			out = append(out, value(t, r).Uint)
		}
	}
	return out
}

// TC_FAN_2_1 steps 2-6 and Test_TC_FAN_2_2 steps 2-4: types and ranges of the attributes (4.4.6).
func TestFanAttributes(t *testing.T) {
	f := newFanRig(t)
	if fm := f.get(f.ep, fc.ID, 0xFFFC).Uint; fm != uint64(fc.FeatureMultiSpeed|fc.FeatureAuto|fc.FeatureStep) {
		t.Errorf("FeatureMap %#x", fm)
	}
	if seq := f.attr(fc.AttributeFanModeSequence); seq != uint64(fc.FanModeSequenceOffLowMedHighAuto) {
		t.Errorf("FanModeSequence %d", seq)
	}
	if m := f.attr(fc.AttributeFanMode); m > uint64(fc.FanModeAuto) || m == uint64(fc.FanModeOn) {
		t.Errorf("FanMode %d", m)
	}
	if p := f.attr(fc.AttributePercentSetting); p > 100 {
		t.Errorf("PercentSetting %d", p)
	}
	if p := f.attr(fc.AttributePercentCurrent); p > 100 {
		t.Errorf("PercentCurrent %d", p)
	}
	speedMax := f.attr(fc.AttributeSpeedMax)
	if speedMax < 1 || speedMax > 100 {
		t.Fatalf("SpeedMax %d", speedMax)
	}
	if s := f.attr(fc.AttributeSpeedSetting); s > speedMax {
		t.Errorf("SpeedSetting %d", s)
	}
	if s := f.attr(fc.AttributeSpeedCurrent); s > speedMax {
		t.Errorf("SpeedCurrent %d", s)
	}
	if len(f.sent) != 0 {
		t.Errorf("a bridged fan was driven at creation: %+v", f.sent)
	}
}

// A write is answered at once (the IM holds only invoke responses); the currents follow
// once the fan took it; a mode outside the sequence is CONSTRAINT_ERROR (4.4.6.1).
func TestFanWrite(t *testing.T) {
	f := newFanRig(t)
	f.ok("PercentSetting 50", f.set(fc.AttributePercentSetting, n64(50)))
	if f.attr(fc.AttributeFanMode) != uint64(fc.FanModeMedium) || f.attr(fc.AttributeSpeedSetting) != 5 {
		t.Fatalf("mode %d, speed %d", f.attr(fc.AttributeFanMode), f.attr(fc.AttributeSpeedSetting))
	}
	f.run()
	if f.attr(fc.AttributePercentCurrent) != 50 || f.attr(fc.AttributeSpeedCurrent) != 5 {
		t.Errorf("currents %d %d", f.attr(fc.AttributePercentCurrent), f.attr(fc.AttributeSpeedCurrent))
	}
	if st := f.set(fc.AttributePercentSetting, dm.Null[uint64]()); st != im.InvalidInState {
		t.Errorf("null outside Auto: %v", st)
	}
	if st := f.set(fc.AttributeFanMode, n64(7)); st != im.ConstraintError {
		t.Errorf("FanMode 7: %v", st)
	}
	f.ok("FanMode Auto", f.set(fc.AttributeFanMode, n64(uint64(fc.FanModeAuto))))
	f.run()
	if last := f.sent[len(f.sent)-1]; last.Mode != fc.FanModeAuto || !last.Percent.IsNull() || !f.isNull(fc.AttributePercentSetting) {
		t.Errorf("SetFan got %+v", last)
	}
}

// A mode written while the bridge is slow and then fails: the write is SUCCESS, the
// subscriber sees the new mode, then the old one back; the currents never moved.
func TestFanFailedWriteReverts(t *testing.T) {
	f := newFanRig(t)
	f.ok("FanMode Low", f.set(fc.AttributeFanMode, n64(uint64(fc.FanModeLow))))
	f.run()
	sub := f.subscribe(0, 60, attr(f.ep, fc.ID, uint32(fc.AttributeFanMode)), attr(f.ep, fc.ID, uint32(fc.AttributePercentSetting)),
		attr(f.ep, fc.ID, uint32(fc.AttributePercentCurrent)))
	sub.take()
	f.fanErr = errors.New("CLU212345678: no answer")
	f.ok("FanMode High", f.set(fc.AttributeFanMode, n64(uint64(fc.FanModeHigh))))
	f.wait(100 * time.Millisecond)
	f.run()
	f.wait(100 * time.Millisecond)
	reps := attrReports(sub.take())
	modes, percents := fanValues(t, reps, fc.AttributeFanMode), fanValues(t, reps, fc.AttributePercentSetting)
	if len(modes) != 2 || modes[0] != uint64(fc.FanModeHigh) || modes[1] != uint64(fc.FanModeLow) ||
		len(percents) != 2 || percents[0] != 100 || percents[1] != 33 {
		t.Fatalf("FanMode reports %v, PercentSetting reports %v", modes, percents)
	}
	if cur := fanValues(t, reps, fc.AttributePercentCurrent); len(cur) != 0 || f.attr(fc.AttributePercentCurrent) != 33 {
		t.Errorf("PercentCurrent reports %v, now %d", cur, f.attr(fc.AttributePercentCurrent))
	}
	f.noLeaks()
}

// Step waits for the callback: SUCCESS after it; FAILURE and the revert when it fails;
// TIMEOUT when the bridge does not answer in time, and a late failure still reverts.
func TestFanStepDeferred(t *testing.T) {
	f := newFanRig(t)
	f.ok("SpeedSetting 5", f.set(fc.AttributeSpeedSetting, n64(5)))
	f.run()
	c := f.step(fc.StepDirectionIncrease)
	if len(c.Got) != 0 || f.devN.PendingInvokes() != 1 {
		t.Fatalf("answered before the callback (%d messages)", len(c.Got))
	}
	f.run()
	if st := callStatus(t, c); st != im.Success || f.attr(fc.AttributeSpeedCurrent) != 6 {
		t.Fatalf("%v, SpeedCurrent %d", st, f.attr(fc.AttributeSpeedCurrent))
	}
	f.noLeaks(c)

	f.fanErr = errors.New("CLU212345678: no answer")
	c = f.step(fc.StepDirectionIncrease)
	f.run()
	if st := callStatus(t, c); st != im.Failure || f.attr(fc.AttributeSpeedSetting) != 6 || f.attr(fc.AttributePercentSetting) != 60 {
		t.Fatalf("%v, speed %d (want FAILURE and the revert to 6)", st, f.attr(fc.AttributeSpeedSetting))
	}
	f.noLeaks(c)

	c = f.step(fc.StepDirectionDecrease)
	f.wait(im.DefaultInvokeTimeout + time.Second)
	if st := callStatus(t, c); st != im.Timeout || f.attr(fc.AttributeSpeedSetting) != 5 {
		t.Fatalf("%v, speed %d", st, f.attr(fc.AttributeSpeedSetting))
	}
	f.run() // the late failure
	if f.attr(fc.AttributeSpeedSetting) != 6 || f.attr(fc.AttributeSpeedCurrent) != 6 {
		t.Fatalf("late failure: speed %d, current %d", f.attr(fc.AttributeSpeedSetting), f.attr(fc.AttributeSpeedCurrent))
	}
	f.noLeaks(c)

	f.fanErr = nil
	c = f.step(fc.StepDirectionDecrease)
	f.wait(im.DefaultInvokeTimeout + time.Second)
	f.run() // a late success: the setting stays and the currents follow
	if st := callStatus(t, c); st != im.Timeout || f.attr(fc.AttributeSpeedSetting) != 5 || f.attr(fc.AttributeSpeedCurrent) != 5 {
		t.Fatalf("%v, speed %d, current %d", st, f.attr(fc.AttributeSpeedSetting), f.attr(fc.AttributeSpeedCurrent))
	}
	f.noLeaks(c)
}

// An unreachable fan: Step and writes get FAILURE at once without the callback (as every
// bridged command and write).
func TestFanUnreachable(t *testing.T) {
	f := newFanRig(t)
	f.ok("PercentSetting 20", f.set(fc.AttributePercentSetting, n64(20)))
	f.run()
	if err := f.br.SetReachable(fanUID, false); err != nil {
		t.Fatal(err)
	}
	f.sent = nil
	c := f.step(fc.StepDirectionIncrease)
	if st := callStatus(t, c); st != im.Failure || len(f.work) != 0 || len(f.sent) != 0 || f.attr(fc.AttributePercentSetting) != 20 {
		t.Fatalf("%v, %d callbacks queued, percent %d", st, len(f.work), f.attr(fc.AttributePercentSetting))
	}
	f.noLeaks(c)
	if st := f.set(fc.AttributePercentSetting, n64(90)); st != im.Failure || len(f.work) != 0 || len(f.sent) != 0 ||
		f.attr(fc.AttributePercentSetting) != 20 || f.attr(fc.AttributeFanMode) != uint64(fc.FanModeLow) {
		t.Fatalf("write to the unreachable fan: %v, %d callbacks queued, percent %d", st, len(f.work), f.attr(fc.AttributePercentSetting))
	}
	_ = f.br.SetReachable(fanUID, true)
	c = f.step(fc.StepDirectionIncrease)
	f.run()
	if st := callStatus(t, c); st != im.Success || f.attr(fc.AttributeFanMode) != uint64(fc.FanModeLow) || f.attr(fc.AttributeSpeedSetting) != 3 {
		t.Fatalf("reachable again: %v, speed %d", st, f.attr(fc.AttributeSpeedSetting))
	}
	f.noLeaks(c)
}

// After a restart the fan is on its endpoint with FanMode and PercentSetting from the
// store, nothing drives it, and the currents wait for the application's Report.
func TestFanRestart(t *testing.T) {
	f := newFanRig(t)
	f.ok("PercentSetting 45", f.set(fc.AttributePercentSetting, n64(45)))
	f.run()
	ep := f.ep
	f.devN.Close()
	_ = f.conn.Close()
	f.sent = nil
	f.start()
	f.run()
	f.connect()
	if f.ep != ep || f.attr(fc.AttributeFanMode) != uint64(fc.FanModeMedium) || f.attr(fc.AttributePercentSetting) != 45 ||
		f.attr(fc.AttributeSpeedSetting) != 5 {
		t.Fatalf("endpoint %d (was %d), mode %d, percent %d", f.ep, ep, f.attr(fc.AttributeFanMode), f.attr(fc.AttributePercentSetting))
	}
	if len(f.sent) != 0 || f.attr(fc.AttributePercentCurrent) != 0 {
		t.Errorf("driven at restart %+v, current %d", f.sent, f.attr(fc.AttributePercentCurrent))
	}
	if err := f.fan.FanControl.Report(45); err != nil {
		t.Fatal(err)
	}
	f.run() // the hand-off to the loop
	if f.attr(fc.AttributePercentCurrent) != 45 || f.attr(fc.AttributeSpeedCurrent) != 5 {
		t.Errorf("after Report: currents %d %d", f.attr(fc.AttributePercentCurrent), f.attr(fc.AttributeSpeedCurrent))
	}
}

// TC_FAN_3_1 step 6 subscribes to each Fan Control attribute separately (5 subscriptions on
// one session), writes FanMode Low, Medium, High, reads FanMode after each write and then
// counts the reports: every report a write causes must leave before the answer to the
// controller's next request, or the last PercentSetting report arrives after the count.
// Here: each write's reports arrive with its answer, without the clock moving.
func TestFanReportsBeforeNextAnswer(t *testing.T) {
	f := newFanRig(t)
	var sub *collector
	for _, a := range []fc.AttributeID{fc.AttributePercentSetting, fc.AttributePercentCurrent, fc.AttributeFanMode,
		fc.AttributeSpeedSetting, fc.AttributeSpeedCurrent} {
		sub = f.subscribe(0, 60, attr(f.ep, fc.ID, uint32(a)))
	}
	f.wait(time.Second)
	sub.take()
	for _, c := range []struct {
		mode           fc.FanModeEnum
		percent, speed uint64
	}{{fc.FanModeLow, 33, 1}, {fc.FanModeMedium, 66, 5}, {fc.FanModeHigh, 100, 10}} {
		f.ok("FanMode", f.set(fc.AttributeFanMode, n64(uint64(c.mode))))
		reps := attrReports(sub.take())
		modes, percents, speeds := fanValues(t, reps, fc.AttributeFanMode), fanValues(t, reps, fc.AttributePercentSetting),
			fanValues(t, reps, fc.AttributeSpeedSetting)
		if len(modes) != 1 || len(percents) != 1 || percents[0] != c.percent || len(speeds) != 1 || speeds[0] != c.speed {
			t.Fatalf("mode %d: FanMode reports %v, PercentSetting %v, SpeedSetting %v", c.mode, modes, percents, speeds)
		}
		if got := f.attr(fc.AttributeFanMode); got != uint64(c.mode) {
			t.Fatalf("FanMode %d, want %d", got, c.mode)
		}
		f.run() // the fan takes it: the currents are reported in turn
		sub.take()
	}
}

package main

import (
	"testing"

	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/devices"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
)

// UpOrOpen drives the lift, then the tilt: the motor reports only the axis it starts, so
// the tilt's target goes 10000 → 0 once (review of PR #5: it bounced 10000→0→10000→0).
func TestCoverMotorReportsOneAxis(t *testing.T) {
	env, _, rec := et.Env(nil)
	m := &coverMotor{logf: func(string, ...any) {}, pos: [2]uint16{10000, 10000}}
	c, err := devices.NewWindowCovering(env, devices.WindowCoveringConfig{Tilt: true,
		GoToLift: func(p uint16) error { return m.goTo(0, p) },
		GoToTilt: func(p uint16) error { return m.goTo(1, p) },
		Stop:     m.stop})
	if err != nil {
		t.Fatal(err)
	}
	m.cover = c.Covering
	_ = c.Covering.ReportLift(10000)
	_ = c.Covering.ReportTilt(10000)
	_ = c.Covering.ReportMotion(windowcovering.Stopped, windowcovering.Stopped)
	rec.Clear()
	if _, err := et.Invoke(c.Covering, uint32(wc.CommandUpOrOpen), nil); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	if m.timer != nil { // no tick may run concurrently with the checks below
		m.timer.Stop()
		m.timer = nil
	}
	m.mu.Unlock()
	n := 0
	for _, ch := range rec.Changes {
		if ch.Attribute == uint32(wc.AttributeTargetPositionTiltPercent100ths) {
			n++
		}
	}
	if x, _ := c.Covering.TargetTilt().Get(); n != 1 || x != 0 {
		t.Errorf("TargetTilt changed %d times, now %d", n, x)
	}
}

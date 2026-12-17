package fancontrol

// Edge cases of our own, beyond the ported tests; each names the spec section (Application
// Cluster Specification 4.4) it checks. CONFORMANCE.md has the requirement table.

import (
	"errors"
	"testing"

	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

// queued is a fixture whose Output calls wait in work until run.
type queued struct {
	*fixture
	work []func()
}

func newQueued(t *testing.T, cfg Config) *queued {
	env, _, rec := et.Env(nil)
	q := &queued{fixture: &fixture{t: t, env: env, rec: rec}}
	env.Go = func(f func()) { q.work = append(q.work, f) }
	cfg.Output = func(v Setting) error {
		q.outs = append(q.outs, v)
		return q.fail
	}
	q.s = New(env, cfg)
	q.run()
	return q
}

func (q *queued) run() {
	for len(q.work) > 0 {
		f := q.work[0]
		q.work = q.work[1:]
		f()
	}
}

// 4.4.6.1 with 4.4.6.3.1 and 4.4.6.6.1: the setting each written FanMode leads to, for every
// sequence; Medium's speed is the middle one, at least 1 (CHIP ApplyFanModeSideEffects).
func TestModeToSetting(t *testing.T) {
	for _, c := range []struct {
		seq      fc.FanModeSequenceEnum
		speedMax uint8
		mode     fc.FanModeEnum
		percent  int
		speed    int
	}{
		{fc.FanModeSequenceOffLowMedHigh, 10, fc.FanModeOff, 0, 0},
		{fc.FanModeSequenceOffLowMedHigh, 10, fc.FanModeLow, 33, 1},
		{fc.FanModeSequenceOffLowMedHigh, 10, fc.FanModeMedium, 66, 5},
		{fc.FanModeSequenceOffLowMedHigh, 9, fc.FanModeMedium, 66, 5},
		{fc.FanModeSequenceOffLowMedHigh, 1, fc.FanModeMedium, 66, 1},
		{fc.FanModeSequenceOffLowMedHigh, 10, fc.FanModeHigh, 100, 10},
		{fc.FanModeSequenceOffLowHigh, 3, fc.FanModeLow, 33, 1},
		{fc.FanModeSequenceOffHigh, 100, fc.FanModeHigh, 100, 100},
		{fc.FanModeSequenceOffLowMedHighAuto, 10, fc.FanModeAuto, -1, -1},
		{fc.FanModeSequenceOffHighAuto, 4, fc.FanModeAuto, -1, -1},
	} {
		f := newFixture(t, Config{Sequence: c.seq, SpeedMax: c.speedMax}, nil)
		if c.mode == fc.FanModeOff {
			f.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
		}
		f.mustWrite(attrFanMode, uint64(c.mode))
		if p, sp := f.read(attrPercent), f.read(attrSpeed); p != c.percent || sp != c.speed {
			t.Errorf("sequence %d SpeedMax %d mode %d: percent %d speed %d, want %d %d", c.seq, c.speedMax, c.mode, p, sp, c.percent, c.speed)
		}
	}
}

// 4.4.6.3.1: PercentSetting at its boundaries, 0, 1 and 100, with the speeds (ceil(SpeedMax*p/100)).
func TestPercentBoundaries(t *testing.T) {
	f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh, SpeedMax: 10}, nil)
	for _, c := range []struct{ p, mode, speed int }{
		{1, int(fc.FanModeLow), 1}, {100, int(fc.FanModeHigh), 10}, {0, int(fc.FanModeOff), 0},
		{11, int(fc.FanModeLow), 2}, {10, int(fc.FanModeLow), 1},
	} {
		f.mustWrite(attrPercent, uint64(c.p))
		if m, sp := f.read(attrFanMode), f.read(attrSpeed); m != c.mode || sp != c.speed {
			t.Errorf("%d %%: mode %d speed %d, want %d %d", c.p, m, sp, c.mode, c.speed)
		}
	}
}

// 4.4.6.6.1: for every SpeedMax 1..100 a written SpeedSetting reads back unchanged, and the
// PercentSetting it leads to maps back to the same speed.
func TestSpeedRoundTrip(t *testing.T) {
	for max := 1; max <= 100; max++ {
		f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh, SpeedMax: uint8(max)}, nil)
		for sp := 0; sp <= max; sp++ {
			f.mustWrite(attrSpeed, uint64(sp))
			p := f.read(attrPercent)
			if got := f.read(attrSpeed); got != sp {
				t.Fatalf("SpeedMax %d: speed %d read back %d", max, sp, got)
			}
			if got, _ := f.s.percentSetting(uint8(p)).Speed.Get(); int(got) != sp {
				t.Fatalf("SpeedMax %d: speed %d -> %d %% -> speed %d", max, sp, p, got)
			}
		}
	}
}

// 4.4.6.1: writing the mode the fan is in changes nothing, a PercentSetting inside the
// mode's range stays; a write reports only the attributes that moved.
func TestSameModeAndReporting(t *testing.T) {
	f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh, SpeedMax: 10}, nil)
	f.mustWrite(attrPercent, 40) // Medium, speed 4
	f.rec.Clear()
	f.outs = nil
	f.mustWrite(attrFanMode, uint64(fc.FanModeMedium))
	if f.read(attrPercent) != 40 || len(f.rec.Changes) != 0 || len(f.outs) != 0 {
		t.Errorf("percent %d, changes %v, outputs %v", f.read(attrPercent), f.rec.Changes, f.outs)
	}
	f.mustWrite(attrPercent, 45) // still Medium: FanMode not reported
	if f.rec.Dirty(fc.ID, attrFanMode) || !f.rec.Dirty(fc.ID, attrPercent) || !f.rec.Dirty(fc.ID, attrSpeed) {
		t.Errorf("changes %v", f.rec.Changes)
	}
	f.rec.Clear()
	f.mustWrite(attrPercent, 41) // speed stays 5
	if f.rec.Dirty(fc.ID, attrSpeed) || f.rec.Dirty(fc.ID, attrFanMode) {
		t.Errorf("changes %v", f.rec.Changes)
	}
}

// 4.4.6.3, 4.4.6.6: a null write never changes the value; outside Auto it is INVALID_IN_STATE.
func TestNullWrites(t *testing.T) {
	f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowHighAuto, SpeedMax: 4}, nil)
	f.mustWrite(attrPercent, 60)
	for _, a := range []uint32{attrPercent, attrSpeed} {
		if err := et.WriteNull(f.s, a); !errors.Is(err, im.InvalidInState) {
			t.Errorf("null %#x outside Auto: %v", a, err)
		}
	}
	f.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	f.outs = nil
	for _, a := range []uint32{attrPercent, attrSpeed} {
		if err := et.WriteNull(f.s, a); err != nil {
			t.Errorf("null %#x in Auto: %v", a, err)
		}
	}
	if f.read(attrFanMode) != int(fc.FanModeAuto) || f.read(attrPercent) != -1 || len(f.outs) != 0 {
		t.Errorf("mode %d percent %d outputs %v", f.read(attrFanMode), f.read(attrPercent), f.outs)
	}
	if err := f.write(attrPercent, 255); !errors.Is(err, im.ConstraintError) { // the null marker as a value
		t.Errorf("255: %v", err)
	}
}

// A setting changed again while the fan is still busy: the Output gets only the latest,
// a failure goes back to the setting the fan took last, and subscribers see the revert.
func TestPendingThenFail(t *testing.T) {
	q := newQueued(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh})
	q.mustWrite(attrPercent, 30)
	q.run()
	q.outs = nil
	q.fail = errors.New("CLU: no answer")
	q.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	q.mustWrite(attrFanMode, uint64(fc.FanModeMedium))
	q.rec.Clear()
	q.run()
	if len(q.outs) != 1 || q.outs[0].Mode != fc.FanModeMedium {
		t.Errorf("outputs %+v", q.outs)
	}
	if q.read(attrFanMode) != int(fc.FanModeLow) || q.read(attrPercent) != 30 || q.read(attrPercentCur) != 30 {
		t.Errorf("after the failure: mode %d percent %d current %d", q.read(attrFanMode), q.read(attrPercent), q.read(attrPercentCur))
	}
	if !q.rec.Dirty(fc.ID, attrFanMode) || !q.rec.Dirty(fc.ID, attrPercent) {
		t.Errorf("revert not reported: %v", q.rec.Changes)
	}
}

// 4.4.6.4: ReportCurrent while a setting is pending shows what the fan runs at; the fan
// taking the setting then moves the currents to it.
func TestReportCurrentWhilePending(t *testing.T) {
	q := newQueued(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh, SpeedMax: 10})
	q.env.Post = func(f func()) { f() }
	q.mustWrite(attrPercent, 80)
	q.env.Go = func(f func()) { f() } // the report's hand-off runs now, the Output later
	if err := q.s.ReportCurrent(30); err != nil {
		t.Fatal(err)
	}
	if q.read(attrPercentCur) != 30 || q.read(attrSpeedCur) != 3 || q.read(attrPercent) != 80 {
		t.Errorf("pending: currents %d %d, setting %d", q.read(attrPercentCur), q.read(attrSpeedCur), q.read(attrPercent))
	}
	q.run()
	if q.read(attrPercentCur) != 80 || q.read(attrSpeedCur) != 8 {
		t.Errorf("taken: currents %d %d", q.read(attrPercentCur), q.read(attrSpeedCur))
	}
	if err := q.s.ReportCurrent(55); err != nil {
		t.Fatal(err)
	}
	q.run()
	if q.read(attrPercentCur) != 55 || q.read(attrSpeedCur) != 6 || q.read(attrPercent) != 80 {
		t.Errorf("ramping: currents %d %d, setting %d", q.read(attrPercentCur), q.read(attrSpeedCur), q.read(attrPercent))
	}
}

// A Report (the knob at the fan) while a setting is pending wins: the setting the fan
// took afterwards does not move the currents away from it, and a failure does not revert it.
func TestReportWhilePending(t *testing.T) {
	for _, fail := range []bool{false, true} {
		q := newQueued(t, Config{Sequence: fc.FanModeSequenceOffLowMedHigh})
		q.env.Post = func(f func()) { f() }
		if fail {
			q.fail = errors.New("CLU: no answer")
		}
		q.mustWrite(attrPercent, 80)
		q.env.Go = func(f func()) { f() } // the Report's hand-off runs now, the Output later
		if err := q.s.Report(50); err != nil {
			t.Fatal(err)
		}
		q.run()
		if q.read(attrPercent) != 50 || q.read(attrPercentCur) != 50 || q.read(attrFanMode) != int(fc.FanModeMedium) {
			t.Errorf("fail %v: percent %d current %d mode %d", fail, q.read(attrPercent), q.read(attrPercentCur), q.read(attrFanMode))
		}
	}
}

// A setting the Output took moves the currents; Off zeroes them (4.4.6.4, 4.4.6.7).
func TestCurrentsFollow(t *testing.T) {
	q := newQueued(t, Config{Sequence: fc.FanModeSequenceOffLowMedHighAuto, SpeedMax: 3})
	q.mustWrite(attrFanMode, uint64(fc.FanModeHigh))
	if q.read(attrPercentCur) != 0 {
		t.Error("current moved before the fan took the setting")
	}
	q.run()
	if q.read(attrPercentCur) != 100 || q.read(attrSpeedCur) != 3 {
		t.Errorf("currents %d %d", q.read(attrPercentCur), q.read(attrSpeedCur))
	}
	q.mustWrite(attrFanMode, uint64(fc.FanModeAuto))
	q.run()
	if q.read(attrPercentCur) != 100 { // Auto: the fan reports what it does
		t.Errorf("Auto moved the current to %d", q.read(attrPercentCur))
	}
	q.mustWrite(attrFanMode, uint64(fc.FanModeOff))
	q.run()
	if q.read(attrPercentCur) != 0 || q.read(attrSpeedCur) != 0 {
		t.Errorf("Off: currents %d %d", q.read(attrPercentCur), q.read(attrSpeedCur))
	}
}

// 4.4.6.5: SpeedMax is at most 100; the SPD attributes exist only with SpeedMax.
func TestSpeedMaxClamped(t *testing.T) {
	f := newFixture(t, Config{SpeedMax: 200}, nil)
	if f.read(uint32(fc.AttributeSpeedMax)) != 100 {
		t.Errorf("SpeedMax %d", f.read(uint32(fc.AttributeSpeedMax)))
	}
	s := newFixture(t, Config{}, nil).s
	if s.Setting().Speed != dm.Null[uint8]() {
		t.Error("SpeedSetting without MultiSpeed")
	}
}

// ReportMode: Auto chosen at the device nulls the settings and leaves the currents to
// ReportCurrent; a mode outside the sequence is refused; nothing drives the output.
func TestReportMode(t *testing.T) {
	f := newFixture(t, Config{Sequence: fc.FanModeSequenceOffLowHighAuto, SpeedMax: 4}, nil)
	f.env.Post = func(fn func()) { fn() }
	f.mustWrite(attrPercent, 60)
	f.outs = nil
	if err := f.s.ReportMode(fc.FanModeAuto); err != nil {
		t.Fatal(err)
	}
	if f.read(attrFanMode) != int(fc.FanModeAuto) || f.read(attrPercent) != -1 || f.read(attrSpeed) != -1 || f.read(attrPercentCur) != 60 {
		t.Errorf("Auto: mode %d percent %d speed %d current %d", f.read(attrFanMode), f.read(attrPercent), f.read(attrSpeed), f.read(attrPercentCur))
	}
	if err := f.s.ReportMode(fc.FanModeLow); err != nil {
		t.Fatal(err)
	}
	if f.read(attrPercent) != 33 || f.read(attrPercentCur) != 33 || f.read(attrSpeedCur) != 1 {
		t.Errorf("Low: percent %d currents %d %d", f.read(attrPercent), f.read(attrPercentCur), f.read(attrSpeedCur))
	}
	if err := f.s.ReportMode(fc.FanModeMedium); err == nil {
		t.Error("Medium accepted on Off/Low/High/Auto")
	}
	if len(f.outs) != 0 {
		t.Errorf("ReportMode drove the output: %+v", f.outs)
	}
}

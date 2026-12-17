package node_test

// A Window Covering (lift and tilt) on endpoint 1 over the whole stack with a fake clock,
// driven by a simulated motor. The steps of the connectedhomeip certification test plans
// Test_TC_WNCV_*.yaml (commit 3e201930, vendored in third_party/connectedhomeip/cert-yaml)
// that need no user prompt are transcribed; each names its file and line.

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// motor moves both axes 200 per 100 ms (a full travel in 5 s) and reports like an application.
type motor struct {
	env          *endpoint.Env
	cover        *windowcovering.Server
	pos, target  [2]uint16
	moving       [2]bool
	timer        *endpoint.Timer
	lifts, tilts []uint16
	stops        int
	failLift     error
}

func (m *motor) goTo(axis int, p uint16) error {
	m.target[axis], m.moving[axis] = p, m.pos[axis] != p
	m.report(axis)
	if !m.timer.Active() {
		m.timer = m.env.AfterFunc(100*time.Millisecond, m.tick)
	}
	return nil
}

func (m *motor) stop() error {
	m.stops++
	m.moving = [2]bool{}
	m.timer.Stop()
	m.report(0)
	m.report(1)
	return nil
}

func (m *motor) motion(axis int) windowcovering.Motion {
	switch {
	case !m.moving[axis]:
		return windowcovering.Stopped
	case m.target[axis] < m.pos[axis]:
		return windowcovering.Opening
	}
	return windowcovering.Closing
}

// report reports the motion of one axis only, as an application should.
func (m *motor) report(axis int) {
	if axis == 0 {
		_ = m.cover.ReportLiftMotion(m.motion(0))
	} else {
		_ = m.cover.ReportTiltMotion(m.motion(1))
	}
}

func (m *motor) tick() {
	for a := range 2 {
		if !m.moving[a] {
			continue
		}
		p, t := int(m.pos[a]), int(m.target[a])
		switch {
		case t > p:
			p = min(p+200, t)
		case t < p:
			p = max(p-200, t)
		}
		m.pos[a] = uint16(p)
		if a == 0 {
			_ = m.cover.ReportLift(m.pos[a])
		} else {
			_ = m.cover.ReportTilt(m.pos[a])
		}
		if m.pos[a] == m.target[a] {
			m.moving[a] = false
			m.report(a)
		}
	}
	if m.moving[0] || m.moving[1] {
		m.timer = m.env.AfterFunc(100*time.Millisecond, m.tick)
	}
}

type coverRig struct {
	*lightRig
	cover *devices.WindowCovering
	m     *motor
}

func newCoverRig(t *testing.T) *coverRig {
	c := &coverRig{lightRig: &lightRig{}, m: &motor{}}
	c.rig = newRigWith(t, func(n *node.Node) {
		env := n.Env(1)
		env.Go = func(f func()) { f() }
		env.Post = func(f func()) { f() }
		m := c.m
		m.env, m.timer = env, nil
		var err error
		c.cover, err = devices.NewWindowCovering(env, devices.WindowCoveringConfig{Tilt: true,
			GoToLift: func(p uint16) error {
				m.lifts = append(m.lifts, p)
				if m.failLift != nil {
					return m.failLift
				}
				return m.goTo(0, p)
			},
			GoToTilt: func(p uint16) error { m.tilts = append(m.tilts, p); return m.goTo(1, p) },
			Stop:     m.stop,
		})
		if err != nil {
			t.Fatal(err)
		}
		m.cover = c.cover.Covering
		if err := n.Add(c.cover.Endpoint); err != nil {
			t.Fatal(err)
		}
		_ = m.cover.ReportLift(m.pos[0]) // the application's real state after Add
		_ = m.cover.ReportTilt(m.pos[1])
	})
	c.commission()
	c.connect()
	var done gc.CommissioningCompleteResponse
	c.response(c.invoke(c.cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if done.ErrorCode != gc.CommissioningErrorOK {
		t.Fatalf("CommissioningComplete: %v", done.ErrorCode)
	}
	return c
}

func (c *coverRig) a(id wc.AttributeID) tlv.Value { return c.get(1, wc.ID, uint32(id)) }
func (c *coverRig) au(id wc.AttributeID) uint64   { return c.a(id).Uint }
func (c *coverRig) do(line string, cmd wc.CommandID, f im.Encoder) {
	c.t.Helper()
	c.ok(line, c.cmd(wc.ID, uint32(cmd), f))
}
func (c *coverRig) within(line string, id wc.AttributeID, lo, hi uint64) uint64 {
	c.t.Helper()
	v := c.a(id)
	if v.Kind != tlv.KindUint || v.Uint < lo || v.Uint > hi {
		c.t.Errorf("%s: attribute 0x%x = %+v, want %d..%d", line, id, v, lo, hi)
	}
	return v.Uint
}
func (c *coverRig) is(line string, id wc.AttributeID, want uint64) {
	c.t.Helper()
	if v := c.a(id); v.Kind != tlv.KindUint || v.Uint != want {
		c.t.Errorf("%s: attribute 0x%x = %+v, want %d", line, id, v, want)
	}
}

func goLift(p uint16) im.Encoder {
	return &wc.GoToLiftPercentageRequest{LiftPercent100thsValue: dm.Percent100ths(p)}
}
func goTilt(p uint16) im.Encoder {
	return &wc.GoToTiltPercentageRequest{TiltPercent100thsValue: dm.Percent100ths(p)}
}

const (
	curLift  = wc.AttributeCurrentPositionLiftPercent100ths
	curTilt  = wc.AttributeCurrentPositionTiltPercent100ths
	tgtLift  = wc.AttributeTargetPositionLiftPercent100ths
	tgtTilt  = wc.AttributeTargetPositionTiltPercent100ths
	pctLift  = wc.AttributeCurrentPositionLiftPercentage
	pctTilt  = wc.AttributeCurrentPositionTiltPercentage
	opStatus = wc.AttributeOperationalStatus
)

// Test_TC_WNCV_2_1 to 2_5: attributes, ConfigStatus, Mode, Type, EndProductType.
func TestYAMLWindowCoveringAttributes(t *testing.T) {
	c := newCoverRig(t)
	c.within("2_1 L44 Type", wc.AttributeType, 0, 9)
	c.within("2_1 ConfigStatus", wc.AttributeConfigStatus, 0, 127)
	c.within("2_1 OperationalStatus", opStatus, 0, 127)
	c.within("2_1 EndProductType", wc.AttributeEndProductType, 0, 23)
	c.within("2_1 Mode", wc.AttributeMode, 0, 15)
	c.ok("2_1 Step 1f Mode=0", c.set(wc.ID, uint32(wc.AttributeMode), n64(0)))
	for _, a := range []wc.AttributeID{tgtLift, tgtTilt, curLift, curTilt} {
		c.within("2_1 Step 2", a, 0, 10000)
	}
	c.within("2_1 lift percentage", pctLift, 0, 100)
	c.within("2_1 tilt percentage", pctTilt, 0, 100)
	// 2_2: both position aware: bits 3 and 4 of ConfigStatus.
	if cs := c.au(wc.AttributeConfigStatus); cs&0x18 != 0x18 {
		t.Errorf("2_2 ConfigStatus 0x%x", cs)
	}
	// 2_3: Mode bits drive ConfigStatus and the motion lock.
	mode := uint32(wc.AttributeMode)
	c.ok("2_3 Step 1a", c.set(wc.ID, mode, n64(0x01)))
	c.within("2_3 Step 1b", wc.AttributeConfigStatus, 0x04, 0x7F)
	c.ok("2_3 Step 1c", c.set(wc.ID, mode, n64(0x00)))
	c.ok("2_3 Step 2a", c.set(wc.ID, mode, n64(0x02)))
	if st := c.cmd(wc.ID, uint32(wc.CommandDownOrClose), nil); st != im.Failure { // 2_3 Step 2c
		t.Errorf("2_3 Step 2c DownOrClose in calibration: %v", st)
	}
	c.ok("2_3 Step 2d", c.set(wc.ID, mode, n64(0x00)))
	c.within("2_3 Step 2e", wc.AttributeConfigStatus, 0x01, 0x7F)
	c.do("2_3 Step 2g", wc.CommandDownOrClose, nil)
	c.ok("2_3 Step 3a", c.set(wc.ID, mode, n64(0x04)))
	if st := c.cmd(wc.ID, uint32(wc.CommandDownOrClose), nil); st != im.Busy { // 2_3 Step 3b
		t.Errorf("2_3 Step 3b DownOrClose in maintenance: %v", st)
	}
	c.ok("2_3 Step 3d", c.set(wc.ID, mode, n64(0x00)))
	c.do("2_3 Step 3e", wc.CommandDownOrClose, nil)
	c.within("2_3 Step 3f", wc.AttributeConfigStatus, 0x01, 0x7F)
	if st := c.set(wc.ID, mode, n64(0x10)); st != im.ConstraintError {
		t.Errorf("Mode 0x10: %v", st)
	}
	// 2_4 L65: lift and tilt: TiltBlindLiftAndTilt or Unknown. 2_5 L63: EndProductType.
	if v := c.au(wc.AttributeType); v != 8 && v != 255 {
		t.Errorf("2_4 Type %d", v)
	}
	c.within("2_5 EndProductType", wc.AttributeEndProductType, 0, 23)
}

// Test_TC_WNCV_3_1 (UpOrOpen), 3_2 (DownOrClose) and 3_3 (StopMotion) with their default waits.
func TestYAMLWindowCoveringMotion(t *testing.T) {
	c := newCoverRig(t)
	c.do("3_1 L66 Step 1a", wc.CommandDownOrClose, nil)
	c.wait(5 * time.Second) // L72
	c.within("3_1 L82 Step 1c", curLift, 1, 10000)
	c.within("3_1 L95 Step 1d", pctLift, 1, 100)
	c.within("3_1 L108 Step 1e", curTilt, 1, 10000)
	c.within("3_1 L121 Step 1f", pctTilt, 1, 100)
	c.do("3_1 L137 Step 2a", wc.CommandUpOrOpen, nil)
	c.wait(200 * time.Millisecond)
	c.is("3_1 L151 Step 2c", tgtLift, 0)
	c.is("3_1 L161 Step 2d", tgtTilt, 0)
	c.wait(time.Second)
	if v := c.au(opStatus); !slices.Contains([]uint64{5, 17, 21}, v) { // L183
		t.Errorf("3_1 L183 Step 3a OperationalStatus %d", v)
	}
	c.wait(3 * time.Second)
	c.within("3_1 L202 Step 3b", curLift, 0, 9999)
	c.within("3_1 L215 Step 3c", pctLift, 0, 99)
	c.within("3_1 L228 Step 3d", curTilt, 0, 9999)
	c.within("3_1 L241 Step 3e", pctTilt, 0, 99)
	c.do("3_1 L256 Step 4a", wc.CommandStopMotion, nil)
	c.wait(time.Second)
	c.is("3_1 L270 Step 4c", opStatus, 0)
	c.wait(500 * time.Millisecond)
	c.within("3_1 L287 Step 5b", tgtLift, 0, 9999)
	c.within("3_1 L300 Step 5c", tgtTilt, 0, 9999)

	c.do("3_2 L66 Step 1a", wc.CommandUpOrOpen, nil)
	c.wait(5 * time.Second)
	c.within("3_2 L82 Step 1c", curLift, 0, 9999)
	c.do("3_2 L137 Step 2a", wc.CommandDownOrClose, nil)
	c.wait(200 * time.Millisecond)
	c.is("3_2 L151 Step 2c", tgtLift, 10000)
	c.is("3_2 L161 Step 2d", tgtTilt, 10000)
	c.wait(time.Second)
	if v := c.au(opStatus); !slices.Contains([]uint64{10, 34, 42}, v) { // L183
		t.Errorf("3_2 L183 Step 3a OperationalStatus %d", v)
	}
	c.wait(3 * time.Second)
	c.within("3_2 L202 Step 3b", curLift, 1, 10000)
	c.do("3_2 L256 Step 4a", wc.CommandStopMotion, nil)
	c.wait(time.Second)
	c.is("3_2 L270 Step 4c", opStatus, 0)
	c.within("3_2 L287 Step 5b", tgtLift, 1, 10000)

	c.do("3_3 Step 1a", wc.CommandDownOrClose, nil)
	c.wait(6 * time.Second)
	c.do("3_3 Step 1c", wc.CommandUpOrOpen, nil)
	c.wait(2 * time.Second)
	c.within("3_3 Step 1e", opStatus, 0, 63)
	c.wait(2 * time.Second)
	c.do("3_3 Step 2a", wc.CommandStopMotion, nil)
	c.wait(3 * time.Second)
	c.is("3_3 Step 2c", opStatus, 0)
	c.wait(2 * time.Second)
	c.is("3_3 Step 2e", opStatus, 0)
	lift := c.within("3_3 Step 3a", curLift, 0, 10000)
	c.is("3_3 Step 3b", tgtLift, lift)
	tilt := c.within("3_3 Step 4a", curTilt, 0, 10000)
	c.is("3_3 Step 4b", tgtTilt, tilt)
}

// Test_TC_WNCV_3_4 and 3_5: full open and full close within PIXIT.WNCV.FULLMOTION (6 s).
func TestYAMLWindowCoveringFullMotion(t *testing.T) {
	c := newCoverRig(t)
	c.do("3_4 Step 1a", wc.CommandDownOrClose, nil)
	c.wait(5 * time.Second)
	c.do("3_4 Step 2a", wc.CommandUpOrOpen, nil)
	c.wait(6 * time.Second)
	c.is("3_4 Step 2c", opStatus, 0)
	c.is("3_4 Step 3a", curLift, 0)
	c.is("3_4 Step 3b", pctLift, 0)
	c.is("3_4 Step 3c", curTilt, 0)
	c.is("3_4 Step 3d", pctTilt, 0)
	c.do("3_5 L55 Step 1a", wc.CommandUpOrOpen, nil)
	c.wait(5 * time.Second)
	c.do("3_5 L72 Step 2a", wc.CommandDownOrClose, nil)
	c.wait(6 * time.Second)
	c.is("3_5 L86 Step 2c", opStatus, 0)
	c.is("3_5 L96 Step 3a", curLift, 10000)
	c.is("3_5 L106 Step 3b", pctLift, 100)
	c.is("3_5 L116 Step 3c", curTilt, 10000)
	c.is("3_5 L126 Step 3d", pctTilt, 100)
}

// Test_TC_WNCV_4_1 to 4_4: GoToLiftPercentage and GoToTiltPercentage, and bad values.
func TestYAMLWindowCoveringGoTo(t *testing.T) {
	c := newCoverRig(t)
	for _, s := range []struct {
		name          string
		cmd           wc.CommandID
		f             func(uint16) im.Encoder
		cur, tgt, pct wc.AttributeID
	}{
		{"4_1", wc.CommandGoToLiftPercentage, goLift, curLift, tgtLift, pctLift},
		{"4_2", wc.CommandGoToTiltPercentage, goTilt, curTilt, tgtTilt, pctTilt},
	} {
		c.do(s.name+" Step 1a", wc.CommandDownOrClose, nil)
		c.wait(6 * time.Second)
		for _, p := range []uint16{2500, 7520} {
			c.do(s.name+" GoTo", s.cmd, s.f(p))
			c.wait(100 * time.Millisecond)
			c.is(s.name+" target", s.tgt, uint64(p))
			c.wait(6 * time.Second)
			c.is(s.name+" OperationalStatus", opStatus, 0)
			c.is(s.name+" current", s.cur, uint64(p))
			c.is(s.name+" percentage", s.pct, uint64(p/100))
		}
	}
	for _, s := range []struct {
		name string
		cmd  wc.CommandID
		f    func(uint16) im.Encoder
		cur  wc.AttributeID
		pct  wc.AttributeID
	}{{"4_3", wc.CommandGoToLiftPercentage, goLift, curLift, pctLift}, {"4_4", wc.CommandGoToTiltPercentage, goTilt, curTilt, pctTilt}} {
		cur := c.within(s.name+" Step 1a", s.cur, 0, 10000)
		c.is(s.name+" Step 1b", s.pct, cur/100)
		for _, bad := range []uint16{0x3000, 10001, 0xFFFF} {
			if st := c.cmd(wc.ID, uint32(s.cmd), s.f(bad)); st != im.ConstraintError {
				t.Errorf("%s %d: %v", s.name, bad, st)
			}
		}
	}
}

// Test_TC_WNCV_4_5: the positions after a stop survive a restart of the device.
func TestYAMLWindowCoveringRestart(t *testing.T) {
	c := newCoverRig(t)
	c.do("4_5 Step 0b", wc.CommandUpOrOpen, nil)
	c.wait(6 * time.Second)
	c.do("4_5 Step 1a", wc.CommandGoToLiftPercentage, goLift(9000))
	c.wait(time.Second)
	c.do("4_5 Step 1c", wc.CommandStopMotion, nil)
	c.wait(500 * time.Millisecond)
	c.do("4_5 Step 2a", wc.CommandGoToTiltPercentage, goTilt(9000))
	c.wait(time.Second)
	c.do("4_5 Step 2c", wc.CommandStopMotion, nil)
	c.wait(500 * time.Millisecond)
	lift, tilt := c.au(curLift), c.au(curTilt)
	if lift == 0 || tilt == 0 {
		t.Fatalf("nothing moved: %d %d", lift, tilt)
	}
	c.m.pos = [2]uint16{uint16(lift), uint16(tilt)}
	c.devN.Close()
	_ = c.conn.Close()
	c.start() // Step 3c: reboot
	c.connect()
	c.is("4_5 Step 3e", curLift, lift)
	c.is("4_5 Step 3f", curTilt, tilt)
}

// A failed motor answers FAILURE and puts the target back; nothing keeps "moving".
func TestWindowCoveringMotorFailure(t *testing.T) {
	c := newCoverRig(t)
	c.m.failLift = errors.New("motor")
	if st := c.cmd(wc.ID, uint32(wc.CommandGoToLiftPercentage), goLift(5000)); st != im.Failure {
		t.Errorf("status %v", st)
	}
	c.is("target", tgtLift, 0)
	c.is("OperationalStatus", opStatus, 0)
}

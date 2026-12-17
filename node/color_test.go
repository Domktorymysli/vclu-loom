package node_test

// A bridged Extended Color Light over the whole stack with the fake clock: the steps of the
// connectedhomeip Color Control certification plans Test_TC_CC_3_1 to 6_3 and 8_1
// (third_party/connectedhomeip/cert-yaml, commit 3e201930) without operator steps, each
// naming its file and line; the reporting rules of TC_CC_2_2 (cert-python); commands answered
// after the application (docs/notes/app-api.md), a failure reverted where subscribers see
// it, an unreachable light, and a restart.

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/colorcontrol"
	"github.com/Domktorymysli/vclu-loom/bridge"
	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const colorUID = "CLU212345678.LED0001"

type colorRig struct {
	*slowRig
	br       *bridge.Bridge
	light    *devices.ColorLight
	ep       uint16
	colors   []colorcontrol.Color
	colorErr error
}

// newColorRig bridges an Extended Color Light (153..500 mireds) whose callbacks wait until run.
func newColorRig(t *testing.T) *colorRig {
	c := &colorRig{slowRig: &slowRig{lightRig: &lightRig{}}}
	c.rig = newRigWith(t, c.setup)
	c.run()
	c.cs = c.commissioned()
	return c
}

func (c *colorRig) setup(n *node.Node) {
	var err error
	if c.br, err = bridge.New(n, bridge.Config{}); err != nil {
		c.t.Fatal(err)
	}
	env, err := c.br.Env(colorUID)
	if err != nil {
		c.t.Fatal(err)
	}
	env.Go = func(fn func()) { c.work = append(c.work, fn) }
	env.Post = inline
	c.light = devices.NewExtendedColorLight(env, devices.ColorLightConfig{
		SetOn:    func(on bool) error { c.on = append(c.on, on); return nil },
		SetLevel: func(v uint8) error { c.levels = append(c.levels, v); return nil },
		SetColor: func(v colorcontrol.Color) error { c.colors = append(c.colors, v); return c.colorErr }})
	if _, err := c.br.Add(bridge.Device{UniqueID: colorUID, Name: "Living room LED"}, c.light.Endpoint); err != nil {
		c.t.Fatal(err)
	}
	c.ep = c.light.ID
}

// send invokes a command of the light without waiting for the response.
func (c *colorRig) send(cluster, cmd uint32, fields im.Encoder) *stacktest.Call {
	c.t.Helper()
	if fields == nil {
		fields = emptyFields{}
	}
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(c.ep, cluster, cmd), Fields: encode(c.t, fields)}}}
	b, _ := req.Encode()
	call := c.ctrl.Request(c.cs, im.OpInvokeRequest, b)
	c.w.Net.Flush()
	return call
}

// do invokes a command, lets the application answer and returns the status.
func (c *colorRig) do(cluster, cmd uint32, fields im.Encoder) im.Status {
	c.t.Helper()
	call := c.send(cluster, cmd, fields)
	c.run()
	st := callStatus(c.t, call)
	call.Close()
	c.w.Net.Flush()
	return st
}

func (c *colorRig) cc(cmd cc.CommandID, fields im.Encoder) im.Status {
	return c.do(cc.ID, uint32(cmd), fields)
}

func (c *colorRig) u(a cc.AttributeID) uint64 { return c.get(c.ep, cc.ID, uint32(a)).Uint }

// pause lets d pass, the application taking the steps meanwhile.
func (c *colorRig) pause(d time.Duration) {
	c.wait(d)
	c.run()
}

// in checks an attribute against the range of a plan step.
func (c *colorRig) in(line int, a cc.AttributeID, lo, hi uint64) {
	c.t.Helper()
	if v := c.u(a); v < lo || v > hi {
		c.t.Errorf("line %d: attribute %#x = %d, want %d..%d", line, a, v, lo, hi)
	}
}

// prelude is step 1a/1b of each plan: Options 0, On.
func (c *colorRig) prelude() {
	c.t.Helper()
	w := tlv.NewWriter()
	w.Uint(tlv.Anonymous(), 0)
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(c.ep, cc.ID, uint32(cc.AttributeOptions)), Data: data}}}.Encode()
	call := c.ctrl.Request(c.cs, im.OpWriteRequest, b)
	c.w.Net.Flush()
	call.Close()
	c.ok("On", c.do(oo.ID, uint32(oo.CommandOn), nil))
}

func hue(h uint8, dir cc.DirectionEnum, tt uint16) *cc.MoveToHueRequest {
	return &cc.MoveToHueRequest{Hue: h, Direction: dir, TransitionTime: tt}
}

// Test_TC_CC_3_1.yaml: MoveToHue with the four directions.
func TestColorCC31(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	for _, s := range []struct {
		from, to uint8
		dir      cc.DirectionEnum
		line     int
		r10, r20 [2]uint64 // after 10 s and 20 s
		end      [2]uint64
	}{
		{60, 120, cc.DirectionShortest, 56, [2]uint64{77, 83}, [2]uint64{94, 106}, [2]uint64{111, 129}},
		{60, 135, cc.DirectionLongest, 176, [2]uint64{0, 254}, [2]uint64{177, 213}, [2]uint64{108, 162}},
		{60, 120, cc.DirectionUp, 299, [2]uint64{77, 83}, [2]uint64{94, 106}, [2]uint64{111, 129}},
		{120, 60, cc.DirectionDown, 419, [2]uint64{97, 103}, [2]uint64{74, 86}, [2]uint64{51, 69}},
	} {
		c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(s.from, cc.DirectionShortest, 0)))
		c.pause(100 * time.Millisecond)
		c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(s.to, s.dir, 300)))
		if s.dir == cc.DirectionLongest { // 3c reads after 5 s, 3d after 20 s (Test_TC_CC_3_1.yaml:232, :252)
			c.pause(5 * time.Second)
			c.in(232, cc.AttributeCurrentHue, 25, 35)
			c.pause(15 * time.Second)
		} else {
			c.pause(10 * time.Second)
			c.in(s.line, cc.AttributeCurrentHue, s.r10[0], s.r10[1])
			c.pause(10 * time.Second)
		}
		c.in(s.line, cc.AttributeCurrentHue, s.r20[0], s.r20[1])
		c.pause(10 * time.Second)
		c.in(s.line, cc.AttributeCurrentHue, s.end[0], s.end[1])
		c.pause(5 * time.Second)
		c.in(s.line, cc.AttributeCurrentHue, s.end[0], s.end[1])
	}
	c.in(539, cc.AttributeColorMode, 0, 0)
	c.in(549, cc.AttributeEnhancedColorMode, 0, 0)
}

// Test_TC_CC_3_2.yaml: MoveHue up and down at 5/s, Stop, and the rate 0 errors.
func TestColorCC32(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(200, cc.DirectionShortest, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("MoveHue up", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeUp, Rate: 5}))
	c.pause(5 * time.Second)
	c.in(109, cc.AttributeCurrentHue, 223, 227)
	c.pause(15 * time.Second)
	c.in(129, cc.AttributeCurrentHue, 30, 60)
	c.pause(10 * time.Second)
	c.ok("MoveHue stop", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeStop, Rate: 5}))
	c.in(165, cc.AttributeCurrentHue, 79, 111)
	c.pause(2 * time.Second)
	c.in(183, cc.AttributeCurrentHue, 79, 111)
	c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(60, cc.DirectionShortest, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("MoveHue down", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeDown, Rate: 5}))
	c.pause(10 * time.Second)
	c.in(246, cc.AttributeCurrentHue, 4, 16)
	c.pause(10 * time.Second)
	c.in(264, cc.AttributeCurrentHue, 183, 247)
	c.pause(10 * time.Second)
	c.ok("MoveHue stop", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeStop, Rate: 5}))
	c.in(298, cc.AttributeCurrentHue, 140, 190)
	c.pause(2 * time.Second)
	c.in(316, cc.AttributeCurrentHue, 140, 190)
	c.in(325, cc.AttributeColorMode, 0, 0)
	if st := c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeUp}); st != im.InvalidCommand { // :345
		t.Errorf("rate 0 up: %v", st)
	}
	if st := c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeDown}); st != im.InvalidCommand { // :363
		t.Errorf("rate 0 down: %v", st)
	}
	c.ok("stop rate 0", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeStop})) // :381
}

// Test_TC_CC_3_3.yaml: StepHue over the top and below 0.
func TestColorCC33(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(200, cc.DirectionShortest, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("StepHue up", c.cc(cc.CommandStepHue, &cc.StepHueRequest{StepMode: cc.StepModeUp, StepSize: 80, TransitionTime: 200}))
	c.pause(5 * time.Second)
	c.in(109, cc.AttributeCurrentHue, 217, 223)
	c.pause(15 * time.Second)
	c.in(128, cc.AttributeCurrentHue, 13, 37)
	c.pause(5 * time.Second)
	c.in(147, cc.AttributeCurrentHue, 23, 27)
	c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(50, cc.DirectionShortest, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("StepHue down", c.cc(cc.CommandStepHue, &cc.StepHueRequest{StepMode: cc.StepModeDown, StepSize: 100, TransitionTime: 200}))
	c.pause(5 * time.Second)
	c.in(210, cc.AttributeCurrentHue, 21, 29)
	c.pause(15 * time.Second)
	c.in(228, cc.AttributeCurrentHue, 190, 220)
	c.pause(5 * time.Second)
	c.in(247, cc.AttributeCurrentHue, 203, 207)
	for _, m := range []cc.StepModeEnum{cc.StepModeUp, cc.StepModeDown} { // :276, :296
		if st := c.cc(cc.CommandStepHue, &cc.StepHueRequest{StepMode: m}); st != im.InvalidCommand {
			t.Errorf("step 0: %v", st)
		}
	}
}

// Test_TC_CC_4_1.yaml to 4_4.yaml: the saturation commands and MoveToHueAndSaturation.
func TestColorCC4(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	sat := func(v uint8, tt uint16) *cc.MoveToSaturationRequest {
		return &cc.MoveToSaturationRequest{Saturation: v, TransitionTime: tt}
	}
	c.ok("4_1 MoveToSaturation", c.cc(cc.CommandMoveToSaturation, sat(60, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_1 MoveToSaturation", c.cc(cc.CommandMoveToSaturation, sat(120, 300)))
	for _, r := range []struct {
		d      time.Duration
		line   int
		lo, hi uint64
	}{{10 * time.Second, 108, 68, 92}, {10 * time.Second, 126, 80, 115}, {10 * time.Second, 144, 102, 138}, {5 * time.Second, 162, 102, 138}} {
		c.pause(r.d)
		c.in(r.line, cc.AttributeCurrentSaturation, r.lo, r.hi)
	}
	// Test_TC_CC_4_2.yaml: MoveSaturation at 5/s.
	c.ok("4_2", c.cc(cc.CommandMoveToSaturation, sat(150, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_2 up", c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: cc.MoveModeUp, Rate: 5}))
	c.pause(10 * time.Second)
	c.in(105, cc.AttributeCurrentSaturation, 170, 230)
	c.pause(10 * time.Second)
	c.in(123, cc.AttributeCurrentSaturation, 216, 254)
	c.ok("4_2", c.cc(cc.CommandMoveToSaturation, sat(120, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_2 down", c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: cc.MoveModeDown, Rate: 5}))
	c.pause(10 * time.Second)
	c.in(200, cc.AttributeCurrentSaturation, 59, 81)
	c.pause(10 * time.Second)
	c.in(220, cc.AttributeCurrentSaturation, 5, 35)
	c.pause(10 * time.Second)
	c.in(238, cc.AttributeCurrentSaturation, 0, 10)
	c.ok("4_2", c.cc(cc.CommandMoveToSaturation, sat(150, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_2 up", c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: cc.MoveModeUp, Rate: 5}))
	c.pause(10 * time.Second)
	c.ok("4_2 stop", c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: cc.MoveModeStop, Rate: 5}))
	c.in(322, cc.AttributeCurrentSaturation, 170, 230)
	c.pause(2 * time.Second)
	c.in(340, cc.AttributeCurrentSaturation, 170, 230)
	for _, m := range []cc.MoveModeEnum{cc.MoveModeUp, cc.MoveModeDown} { // :369, :387
		if st := c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: m}); st != im.InvalidCommand {
			t.Errorf("rate 0: %v", st)
		}
	}
	// Test_TC_CC_4_3.yaml: StepSaturation to and past the limits.
	c.ok("4_3", c.cc(cc.CommandMoveToSaturation, sat(200, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_3 up", c.cc(cc.CommandStepSaturation, &cc.StepSaturationRequest{StepMode: cc.StepModeUp, StepSize: 40, TransitionTime: 200}))
	c.pause(10 * time.Second)
	c.in(107, cc.AttributeCurrentSaturation, 187, 253)
	c.pause(15 * time.Second)
	c.in(143, cc.AttributeCurrentSaturation, 204, 254)
	c.ok("4_3 up", c.cc(cc.CommandStepSaturation, &cc.StepSaturationRequest{StepMode: cc.StepModeUp, StepSize: 20, TransitionTime: 100}))
	c.pause(10 * time.Second)
	c.in(179, cc.AttributeCurrentSaturation, 216, 254)
	c.ok("4_3", c.cc(cc.CommandMoveToSaturation, sat(50, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("4_3 down", c.cc(cc.CommandStepSaturation, &cc.StepSaturationRequest{StepMode: cc.StepModeDown, StepSize: 40, TransitionTime: 200}))
	c.pause(10 * time.Second)
	c.in(240, cc.AttributeCurrentSaturation, 25, 35)
	c.pause(15 * time.Second)
	c.in(276, cc.AttributeCurrentSaturation, 8, 12)
	c.ok("4_3 down", c.cc(cc.CommandStepSaturation, &cc.StepSaturationRequest{StepMode: cc.StepModeDown, StepSize: 20, TransitionTime: 100}))
	c.pause(10 * time.Second)
	c.in(312, cc.AttributeCurrentSaturation, 0, 0)
	// Test_TC_CC_4_4.yaml: MoveToHueAndSaturation.
	c.ok("4_4", c.cc(cc.CommandMoveToHueAndSaturation, &cc.MoveToHueAndSaturationRequest{Hue: 200, Saturation: 50}))
	c.pause(100 * time.Millisecond)
	c.in(83, cc.AttributeCurrentHue, 170, 230)
	c.in(92, cc.AttributeCurrentSaturation, 42, 58)
	c.ok("4_4", c.cc(cc.CommandMoveToHueAndSaturation, &cc.MoveToHueAndSaturationRequest{Hue: 160, Saturation: 80, TransitionTime: 200}))
	c.pause(10 * time.Second)
	c.in(128, cc.AttributeCurrentHue, 160, 200)
	c.in(137, cc.AttributeCurrentSaturation, 50, 80)
	c.pause(10 * time.Second)
	c.in(155, cc.AttributeCurrentHue, 135, 185)
	c.in(164, cc.AttributeCurrentSaturation, 68, 92)
	c.in(201, cc.AttributeColorMode, 0, 0)
}

func color(x, y, tt uint16, mask, override cc.OptionsBitmap) *cc.MoveToColorRequest {
	return &cc.MoveToColorRequest{ColorX: x, ColorY: y, TransitionTime: tt, OptionsMask: mask, OptionsOverride: override}
}

// Test_TC_CC_5_1.yaml: MoveToColor, and ExecuteIfOff with the light off (steps 4 and 5).
func TestColorCC51(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	xy := func(line int, xlo, xhi, ylo, yhi uint64) {
		c.t.Helper()
		c.in(line, cc.AttributeCurrentX, xlo, xhi)
		c.in(line, cc.AttributeCurrentY, ylo, yhi)
	}
	c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(32768, 19660, 0, 0, 0)))
	c.pause(100 * time.Millisecond)
	xy(82, 27853, 37683, 16711, 22609)
	c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(13107, 13107, 200, 0, 0)))
	c.pause(10 * time.Second)
	xy(127, 13107, 32768, 13107, 19660)
	c.pause(10 * time.Second)
	xy(154, 11141, 15073, 11141, 15073)
	c.pause(5 * time.Second)
	xy(181, 11141, 15073, 11141, 15073)
	for _, options := range []uint64{0, 1} { // step 4 (Options 0) and step 5 (Options 1)
		w := tlv.NewWriter()
		w.Uint(tlv.Anonymous(), options)
		data, _ := w.Bytes()
		b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(c.ep, cc.ID, uint32(cc.AttributeOptions)), Data: data}}}.Encode()
		call := c.ctrl.Request(c.cs, im.OpWriteRequest, b)
		c.w.Net.Flush()
		call.Close()
		c.ok("On", c.do(oo.ID, uint32(oo.CommandOn), nil))
		c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(32768, 19660, 0, 0, 0)))
		c.pause(100 * time.Millisecond)
		xy(246, 27853, 37683, 16711, 22609)
		c.ok("Off", c.do(oo.ID, uint32(oo.CommandOff), nil))
		c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(13107, 13107, 0, 0, 0)))
		c.pause(100 * time.Millisecond)
		if options == 0 { // Test_TC_CC_5_1.yaml:296: not executed while off
			xy(296, 32768, 32768, 19660, 19660)
		} else { // :492: Options.ExecuteIfOff
			xy(492, 11141, 15073, 11141, 15073)
		}
		before := [2]uint64{c.u(cc.AttributeCurrentX), c.u(cc.AttributeCurrentY)}
		c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(13107, 32768, 0, cc.OptionsExecuteIfOff, 0)))
		c.pause(100 * time.Millisecond)
		xy(337, before[0], before[0], before[1], before[1]) // :337, :537: the mask clears ExecuteIfOff
		c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(26214, 32768, 0, cc.OptionsExecuteIfOff, cc.OptionsExecuteIfOff)))
		c.pause(100 * time.Millisecond)
		xy(378, 22282, 30146, 27853, 37683)
	}
	c.in(596, cc.AttributeColorMode, 1, 1)
	c.in(606, cc.AttributeEnhancedColorMode, 1, 1)
}

// Test_TC_CC_5_2.yaml and 5_3.yaml: MoveColor, StopMoveStep, StepColor.
func TestColorCC5(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	xy := func(line int, xlo, xhi, ylo, yhi uint64) {
		c.t.Helper()
		c.in(line, cc.AttributeCurrentX, xlo, xhi)
		c.in(line, cc.AttributeCurrentY, ylo, yhi)
	}
	c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(33000, 26000, 0, 0, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("MoveColor", c.cc(cc.CommandMoveColor, &cc.MoveColorRequest{RateX: -100, RateY: 100}))
	c.pause(10 * time.Second)
	xy(105, 27200, 36800, 22900, 31100)
	c.pause(10 * time.Second)
	xy(132, 26350, 35650, 23800, 32200)
	c.pause(10 * time.Second)
	xy(159, 25500, 34500, 24650, 33350)
	c.ok("StopMoveStep", c.cc(cc.CommandStopMoveStep, &cc.StopMoveStepRequest{}))
	xy(190, 25500, 34500, 24650, 33350)
	c.ok("MoveColor 0 0", c.cc(cc.CommandMoveColor, &cc.MoveColorRequest{})) // :229
	c.ok("MoveToColor", c.cc(cc.CommandMoveToColor, color(33000, 20000, 0, 0, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("StepColor", c.cc(cc.CommandStepColor, &cc.StepColorRequest{StepX: -20000, StepY: -6000, TransitionTime: 200}))
	c.pause(10 * time.Second)
	xy(109, 13000, 33000, 14000, 20000)
	c.pause(10 * time.Second)
	xy(136, 11050, 14950, 11900, 16100)
	if st := c.cc(cc.CommandStepColor, &cc.StepColorRequest{}); st != im.InvalidCommand { // 5_3:201
		t.Errorf("StepColor 0 0: %v", st)
	}
	c.in(191, cc.AttributeEnhancedColorMode, 1, 1)
}

func ctMove(mode cc.MoveModeEnum, rate, lo, hi uint16) *cc.MoveColorTemperatureRequest {
	return &cc.MoveColorTemperatureRequest{MoveMode: mode, Rate: rate, ColorTemperatureMinimumMireds: lo, ColorTemperatureMaximumMireds: hi}
}

// Test_TC_CC_6_1.yaml to 6_3.yaml: the color temperature commands within the physical range.
func TestColorCC6(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	lo, hi := c.u(cc.AttributeColorTempPhysicalMinMireds), c.u(cc.AttributeColorTempPhysicalMaxMireds)
	if lo != 153 || hi != 500 {
		t.Fatal(lo, hi)
	}
	ct := func(m, tt uint16) *cc.MoveToColorTemperatureRequest {
		return &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: m, TransitionTime: tt}
	}
	c.ok("6_1", c.cc(cc.CommandMoveToColorTemperature, ct(310, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("6_1", c.cc(cc.CommandMoveToColorTemperature, ct(250, 300)))
	c.pause(10 * time.Second)
	c.in(147, cc.AttributeColorTemperatureMireds, 246, 334)
	c.pause(10 * time.Second)
	c.in(165, cc.AttributeColorTemperatureMireds, 230, 310)
	c.pause(10 * time.Second)
	c.in(183, cc.AttributeColorTemperatureMireds, 212, 288)
	c.in(210, cc.AttributeColorMode, 2, 2)
	// Test_TC_CC_6_2.yaml: MoveColorTemperature from the middle at a rate crossing the range in 20 s.
	mid, rate := uint16((lo+hi)/2), uint16((hi-lo)/20)
	c.ok("6_2", c.cc(cc.CommandMoveToColorTemperature, ct(mid, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("6_2 up", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeUp, rate, uint16(lo), uint16(hi))))
	c.pause(25 * time.Second)
	c.in(192, cc.AttributeColorTemperatureMireds, hi, hi)
	c.ok("6_2 down", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeDown, rate, uint16(lo), uint16(hi))))
	c.pause(25 * time.Second)
	c.in(270, cc.AttributeColorTemperatureMireds, lo, lo)
	c.ok("6_2 up", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeUp, rate, uint16(lo), uint16(hi))))
	c.pause(10 * time.Second)
	c.ok("6_2 stop", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeStop, rate, uint16(lo), uint16(hi))))
	stopped := c.u(cc.AttributeColorTemperatureMireds)
	c.pause(2 * time.Second)
	c.in(353, cc.AttributeColorTemperatureMireds, stopped, stopped)
	for _, m := range []cc.MoveModeEnum{cc.MoveModeUp, cc.MoveModeDown} { // :382, :404
		if st := c.cc(cc.CommandMoveColorTemperature, ctMove(m, 0, 0, 0)); st != im.InvalidCommand {
			t.Errorf("rate 0: %v", st)
		}
	}
	c.ok("6_2 stop", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeStop, 0, 0, 0))) // :426
	c.ok("6_2 7a", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeDown, 65535, 0, uint16(hi))))
	c.pause(time.Second)
	c.in(476, cc.AttributeColorTemperatureMireds, lo, lo)
	c.ok("6_2 8a", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeUp, 65535, uint16(lo), 0)))
	c.pause(time.Second)
	c.in(516, cc.AttributeColorTemperatureMireds, hi, hi)
	// Test_TC_CC_6_3.yaml: StepColorTemperature.
	step := func(m cc.StepModeEnum, size, tt, lo, hi uint16) *cc.StepColorTemperatureRequest {
		return &cc.StepColorTemperatureRequest{StepMode: m, StepSize: size, TransitionTime: tt, ColorTemperatureMinimumMireds: lo, ColorTemperatureMaximumMireds: hi}
	}
	c.ok("6_3", c.cc(cc.CommandMoveToColorTemperature, ct(mid, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("6_3 up", c.cc(cc.CommandStepColorTemperature, step(cc.StepModeUp, uint16((hi-lo)/2), 200, uint16(lo), uint16(hi))))
	c.pause(25 * time.Second)
	c.in(195, cc.AttributeColorTemperatureMireds, hi-1, hi)
	c.ok("6_3 down", c.cc(cc.CommandStepColorTemperature, step(cc.StepModeDown, uint16(hi-lo), 200, uint16(lo), uint16(hi))))
	c.pause(25 * time.Second)
	c.in(274, cc.AttributeColorTemperatureMireds, lo, lo)
	for _, m := range []cc.StepModeEnum{cc.StepModeUp, cc.StepModeDown} { // :304, :328
		if st := c.cc(cc.CommandStepColorTemperature, step(m, 0, 0, 0, 0)); st != im.InvalidCommand {
			t.Errorf("step 0: %v", st)
		}
	}
	c.ok("6_3 6a", c.cc(cc.CommandStepColorTemperature, step(cc.StepModeUp, uint16(hi), 0, uint16(lo), 0)))
	c.pause(100 * time.Millisecond)
	c.in(384, cc.AttributeColorTemperatureMireds, hi, hi)
	c.ok("6_3 7a", c.cc(cc.CommandStepColorTemperature, step(cc.StepModeDown, uint16(hi), 0, 0, uint16(hi))))
	c.pause(100 * time.Millisecond)
	c.in(426, cc.AttributeColorTemperatureMireds, lo, lo)
	c.in(284, cc.AttributeColorMode, 2, 2)
}

// Test_TC_CC_8_1.yaml: StopMoveStep stops hue, saturation and color temperature moves.
func TestColorCC81(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("MoveToHue", c.cc(cc.CommandMoveToHue, hue(200, cc.DirectionShortest, 0)))
	c.pause(100 * time.Millisecond)
	c.ok("MoveHue", c.cc(cc.CommandMoveHue, &cc.MoveHueRequest{MoveMode: cc.MoveModeUp, Rate: 5}))
	c.pause(5 * time.Second)
	c.ok("Stop", c.cc(cc.CommandStopMoveStep, &cc.StopMoveStepRequest{}))
	c.in(115, cc.AttributeCurrentHue, 221, 229)
	c.pause(2 * time.Second)
	c.in(132, cc.AttributeCurrentHue, 221, 229)
	c.ok("MoveToSaturation", c.cc(cc.CommandMoveToSaturation, &cc.MoveToSaturationRequest{Saturation: 150}))
	c.pause(100 * time.Millisecond)
	c.ok("MoveSaturation", c.cc(cc.CommandMoveSaturation, &cc.MoveSaturationRequest{MoveMode: cc.MoveModeUp, Rate: 5}))
	c.pause(10 * time.Second)
	c.ok("Stop", c.cc(cc.CommandStopMoveStep, &cc.StopMoveStepRequest{}))
	c.in(199, cc.AttributeCurrentSaturation, 192, 208)
	c.pause(2 * time.Second)
	c.in(216, cc.AttributeCurrentSaturation, 192, 208)
	c.ok("MoveToColorTemperature", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 326}))
	c.pause(100 * time.Millisecond)
	c.ok("MoveColorTemperature", c.cc(cc.CommandMoveColorTemperature, ctMove(cc.MoveModeUp, 10, 153, 500)))
	c.pause(10 * time.Second)
	c.ok("Stop", c.cc(cc.CommandStopMoveStep, &cc.StopMoveStepRequest{}))
	stopped := c.u(cc.AttributeColorTemperatureMireds)
	c.pause(2 * time.Second)
	c.in(332, cc.AttributeColorTemperatureMireds, stopped, stopped)
	if stopped < 420 || stopped > 430 {
		t.Errorf("stopped at %d", stopped)
	}
}

// TC_CC_2_2 (cert-python): over 20 s a 10 s transition reports each color attribute at most
// 12 times, and RemainingTime reports 100, then about 150, then 0.
func TestColorReportsQuietly(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	sub := c.subscribe(0, 30, attr(c.ep, cc.ID, uint32(cc.AttributeColorTemperatureMireds)),
		attr(c.ep, cc.ID, uint32(cc.AttributeCurrentHue)), attr(c.ep, cc.ID, uint32(cc.AttributeCurrentX)),
		attr(c.ep, cc.ID, uint32(cc.AttributeRemainingTime)))
	c.pause(time.Second)
	sub.take()
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 500, TransitionTime: 100}))
	c.pause(20 * time.Second)
	c.ok("hue", c.cc(cc.CommandMoveToHue, hue(254, cc.DirectionShortest, 100)))
	c.pause(20 * time.Second)
	c.ok("xy", c.cc(cc.CommandMoveToColor, color(13107, 13107, 100, 0, 0)))
	c.pause(20 * time.Second)
	reps := attrReports(sub.take())
	count := func(a cc.AttributeID) (n int, vals []uint64) {
		for _, r := range reps {
			if r.Data != nil && r.Data.Path.Attribute.Or(0xFFFF) == uint32(a) {
				n++
				vals = append(vals, value(t, r).Uint)
			}
		}
		return n, vals
	}
	for _, a := range []cc.AttributeID{cc.AttributeColorTemperatureMireds, cc.AttributeCurrentHue, cc.AttributeCurrentX} {
		if n, v := count(a); n == 0 || n > 12 {
			t.Errorf("attribute %#x: %d reports %v", a, n, v)
		}
	}
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 250, TransitionTime: 100}))
	c.pause(5 * time.Second)
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 500, TransitionTime: 150}))
	c.pause(20 * time.Second)
	reps = attrReports(sub.take())
	if n, v := count(cc.AttributeRemainingTime); n != 3 || v[0] < 90 || v[0] > 100 || v[1] < 140 || v[1] > 150 || v[2] != 0 {
		t.Errorf("RemainingTime reports %v", v)
	}
}

// A command is answered after SetColor returned; a failure answers FAILURE and the
// subscriber sees the color go back (docs/notes/app-api.md, Command results).
func TestColorDeferredAndRevert(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("MoveToHueAndSaturation", c.cc(cc.CommandMoveToHueAndSaturation, &cc.MoveToHueAndSaturationRequest{Hue: 20, Saturation: 30}))
	sub := c.subscribe(0, 60, attr(c.ep, cc.ID, uint32(cc.AttributeCurrentHue)))
	sub.take()
	call := c.send(cc.ID, uint32(cc.CommandMoveToHue), hue(100, cc.DirectionShortest, 0))
	if len(call.Got) != 0 || c.devN.PendingInvokes() != 1 {
		t.Fatalf("answered before SetColor (%d messages)", len(call.Got))
	}
	c.colorErr = errors.New("CLU212345678: no answer")
	c.run()
	if st := callStatus(t, call); st != im.Failure || c.u(cc.AttributeCurrentHue) != 20 {
		t.Fatalf("%v, hue %d", st, c.u(cc.AttributeCurrentHue))
	}
	c.noLeaks(call)
	c.wait(time.Second)
	var hues []uint64
	for _, r := range attrReports(sub.take()) {
		hues = append(hues, value(t, r).Uint)
	}
	if len(hues) != 2 || hues[0] != 100 || hues[1] != 20 {
		t.Fatalf("hue reports %v", hues)
	}
	c.colorErr = nil
	call = c.send(cc.ID, uint32(cc.CommandMoveToHue), hue(100, cc.DirectionShortest, 0))
	c.wait(im.DefaultInvokeTimeout + time.Second)
	if st := callStatus(t, call); st != im.Timeout {
		t.Fatalf("late: %v", st)
	}
	c.run()
	if c.u(cc.AttributeCurrentHue) != 100 {
		t.Fatalf("late success: hue %d", c.u(cc.AttributeCurrentHue))
	}
	c.noLeaks(call)
}

// An unreachable light answers FAILURE at once without SetColor; reachable again, it works.
func TestColorUnreachable(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	if err := c.br.SetReachable(colorUID, false); err != nil {
		t.Fatal(err)
	}
	c.colors = nil
	call := c.send(cc.ID, uint32(cc.CommandMoveToColor), color(20000, 20000, 0, 0, 0))
	if st := callStatus(t, call); st != im.Failure || len(c.work) != 0 || len(c.colors) != 0 {
		t.Fatalf("%v, %d callbacks", st, len(c.work))
	}
	c.noLeaks(call)
	_ = c.br.SetReachable(colorUID, true)
	if st := c.cc(cc.CommandMoveToColor, color(20000, 20000, 0, 0, 0)); st != im.Success || len(c.colors) == 0 {
		t.Fatalf("%v", st)
	}
}

// After a restart the light is on its endpoint with the stored color and mode, nothing
// drives it, and the application's Report sets it.
func TestColorRestart(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 370}))
	ep := c.ep
	c.devN.Close()
	_ = c.conn.Close()
	c.colors = nil
	c.start()
	c.run()
	c.connect()
	if c.ep != ep || c.u(cc.AttributeColorMode) != 2 || c.u(cc.AttributeColorTemperatureMireds) != 370 || len(c.colors) != 0 {
		t.Fatalf("endpoint %d (was %d), mode %d, mireds %d, driven %v", c.ep, ep, c.u(cc.AttributeColorMode),
			c.u(cc.AttributeColorTemperatureMireds), c.colors)
	}
	if err := c.light.Color.ReportHueSat(10, 254); err != nil {
		t.Fatal(err)
	}
	c.run()
	if c.u(cc.AttributeColorMode) != 0 || c.u(cc.AttributeCurrentHue) != 10 || len(c.colors) != 0 {
		t.Fatalf("after Report: mode %d, hue %d", c.u(cc.AttributeColorMode), c.u(cc.AttributeCurrentHue))
	}
}

// CoupleColorTempToLevel on the device: a level change moves the color temperature
// (Level Control 1.6.6.9, Color Control 3.2.7.22).
func TestColorCoupledToLevel(t *testing.T) {
	c := newColorRig(t)
	c.ok("On", c.do(oo.ID, uint32(oo.CommandOn), nil))
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 300}))
	w := tlv.NewWriter()
	w.Uint(tlv.Anonymous(), uint64(lc.OptionsCoupleColorTempToLevel))
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(c.ep, lc.ID, uint32(lc.AttributeOptions)), Data: data}}}.Encode()
	call := c.ctrl.Request(c.cs, im.OpWriteRequest, b)
	c.w.Net.Flush()
	call.Close()
	c.ok("level 200", c.do(lc.ID, uint32(lc.CommandMoveToLevel), mtl(200, 0, 0, 0)))
	if m := c.u(cc.AttributeColorTemperatureMireds); m == 300 {
		t.Fatal("level 200 did not move the color temperature")
	}
	c.ok("level 254", c.do(lc.ID, uint32(lc.CommandMoveToLevel), mtl(254, 0, 0, 0)))
	if m := c.u(cc.AttributeColorTemperatureMireds); m != 153 {
		t.Fatalf("level 254: %d mireds", m)
	}
	c.ok("level 1", c.do(lc.ID, uint32(lc.CommandMoveToLevel), mtl(1, 0, 0, 0)))
	if m := c.u(cc.AttributeColorTemperatureMireds); m != 500 {
		t.Fatalf("level 1: %d mireds", m)
	}
}

// A Report while a jump's SetColor is still blocked: the echo of the color on its way changes
// nothing; another color shows until the next Report, also after SetColor accepts the jump
// (docs/notes/app-api.md, Commands). The command is answered SUCCESS.
func TestColorReportWhileSetColorBlocked(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("hue 20", c.cc(cc.CommandMoveToHueAndSaturation, &cc.MoveToHueAndSaturationRequest{Hue: 20, Saturation: 254}))
	call := c.send(cc.ID, uint32(cc.CommandMoveToHueAndSaturation), &cc.MoveToHueAndSaturationRequest{Hue: 100, Saturation: 254})
	if len(call.Got) != 0 {
		t.Fatal("answered before SetColor")
	}
	if len(c.work) != 1 {
		t.Fatalf("%d callbacks queued", len(c.work))
	}
	blocked := c.work[0] // SetColor(100) has not returned
	c.work = nil
	r, g, b := colorcontrol.HSToRGB(100, 254)
	h, s, _ := colorcontrol.FromRGB(r, g, b)
	_ = c.light.Color.ReportHueSat(h, s-1) // the module already shows it, read back through RGB
	c.run()                                // the Reports' hand-off to the loop
	if c.u(cc.AttributeCurrentHue) != 100 || c.u(cc.AttributeCurrentSaturation) != 254 {
		t.Fatalf("echo changed the color to %d/%d", c.u(cc.AttributeCurrentHue), c.u(cc.AttributeCurrentSaturation))
	}
	_ = c.light.Color.ReportHueSat(40, 254) // a wall panel set another color meanwhile
	c.run()
	if c.u(cc.AttributeCurrentHue) != 40 {
		t.Fatalf("report not shown: %d", c.u(cc.AttributeCurrentHue))
	}
	blocked()
	c.run()
	if st := callStatus(t, call); st != im.Success || c.u(cc.AttributeCurrentHue) != 40 {
		t.Fatalf("%v, hue %d", st, c.u(cc.AttributeCurrentHue))
	}
	c.noLeaks(call)
}

// CoupleColorTempToLevel during a level transition: each step moves the color temperature,
// the end of the fade lands on the coupled value.
func TestColorCoupledDuringLevelTransition(t *testing.T) {
	c := newColorRig(t)
	c.prelude()
	c.ok("CT", c.cc(cc.CommandMoveToColorTemperature, &cc.MoveToColorTemperatureRequest{ColorTemperatureMireds: 300}))
	w := tlv.NewWriter()
	w.Uint(tlv.Anonymous(), uint64(lc.OptionsCoupleColorTempToLevel))
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(c.ep, lc.ID, uint32(lc.AttributeOptions)), Data: data}}}.Encode()
	call := c.ctrl.Request(c.cs, im.OpWriteRequest, b)
	c.w.Net.Flush()
	call.Close()
	c.ok("level 2", c.do(lc.ID, uint32(lc.CommandMoveToLevel), mtl(2, 0, 0, 0)))
	low := c.u(cc.AttributeColorTemperatureMireds)
	c.ok("fade to 254", c.do(lc.ID, uint32(lc.CommandMoveToLevel), mtl(254, 40, 0, 0))) // 4 s
	c.pause(2 * time.Second)
	mid := c.u(cc.AttributeColorTemperatureMireds)
	c.pause(3 * time.Second)
	if end := c.u(cc.AttributeColorTemperatureMireds); low <= mid || mid <= end || end != 153 {
		t.Fatalf("mireds %d -> %d -> %d", low, mid, end)
	}
}

// Package colorcontrol is the Color Control cluster server (Application Cluster
// Specification 1.4.2, 3.2) with the HueSaturation, XY and ColorTemperature features:
// the hue, saturation, xy and color temperature commands with transitions on the
// injected clock, StopMoveStep, Options and ExecuteIfOff, RemainingTime and the
// quieter reporting of the color attributes, StartUpColorTemperatureMireds, the
// coupling of color temperature to Level Control, scenes and persistence. EnhancedHue
// and ColorLoop are not implemented. Behaviour follows connectedhomeip
// ColorControlCluster.cpp (commit 3e201930); matter.js counterpart:
// behaviors/color-control. CONFORMANCE.md lists the tests and the differences.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop
// unless their comment says otherwise.
package colorcontrol

import (
	"encoding/binary"
	"slices"
	"time"

	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Attribute limits (3.2.7) and timing.
const (
	MaxHue        = 0xFE
	MaxSaturation = 0xFE
	MaxXY         = 0xFEFF
	MinMireds     = 1
	MaxMireds     = 0xFEFF

	maxTransition = 0xFFFE // TransitionTime, RemainingTime
	indefinite    = 0xFFFF // RemainingTime of a MoveHue rate move (CHIP)
	reportDelta   = 10     // RemainingTime change a command reports (3.2.7.3)
	tick          = 100 * time.Millisecond
	recentSent    = 8 // outputs remembered to recognize their echo in a Report
)

// Supported are the features this server implements.
const Supported = cc.FeatureHueSaturation | cc.FeatureXY | cc.FeatureColorTemperature

// OnOff is the On/Off server of the endpoint (behaviors/onoff.Server).
type OnOff interface{ OnOff() bool }

// Color is the color of one mode: Hue and Saturation (0..254), X and Y (CIE 1931,
// value/65536, at most 0xFEFF) or Mireds (color temperature, 1e6/kelvin). Only the
// fields of Mode are meaningful.
type Color struct {
	Mode            cc.ColorModeEnum
	Hue, Saturation uint8
	X, Y            uint16
	Mireds          uint16
}

// Config configures the server.
type Config struct {
	Features cc.Feature // a subset of Supported; other bits are dropped
	OnOff    OnOff      // ExecuteIfOff gate (3.2.8.3); nil: commands always run
	// Physical color temperature range (CT); 0 is 1 and 0xFEFF.
	PhysicalMinMireds, PhysicalMaxMireds uint16
	CoupleMinMireds                      uint16 // CoupleColorTempToLevelMinMireds; 0 is PhysicalMinMireds
	// Defaults used when nothing is stored.
	StartUpMireds dm.Nullable[uint16]
	Initial       dm.Optional[Color] // absent or unsupported: the first of HS, XY, CT with CHIP's defaults
	// Output gets every new color, also the one at start (not on a bridged Env), outside
	// the loop (the LED driver). Transitions hand over a value per 100 ms tick.
	Output func(Color) error
}

// axis is one moving coordinate: start + delta over dur from t0, or delta per second
// without end (rate, MoveHue).
type axis struct {
	on           bool
	t0           time.Time
	start, delta int32
	dur          time.Duration
	rate         bool
}

func (a *axis) at(now time.Time) (int32, bool) {
	e := now.Sub(a.t0)
	switch {
	case a.rate:
		return int32((int64(a.start) + int64(a.delta)*int64(e)/int64(time.Second)) & 0xFFFF), false
	case a.dur <= 0 || e >= a.dur:
		return a.start + a.delta, true
	}
	return a.start + int32(int64(a.delta)*int64(e)/int64(a.dur)), false
}

func (a *axis) left(now time.Time) time.Duration {
	if a.rate {
		return -1
	}
	return max(a.t0.Add(a.dur).Sub(now), 0)
}

// Server is the Color Control cluster server.
type Server struct {
	endpoint.Base
	cfg      Config
	info     im.ClusterInfo
	out      *endpoint.Outlet[Color]
	features cc.Feature
	minM     uint16
	maxM     uint16
	couple   uint16

	c         Color
	options   cc.OptionsBitmap
	remaining uint16
	startUp   dm.Nullable[uint16]

	hue, sat, x, y, ct axis
	switched           bool // the mode changed since the last output
	timer              *endpoint.Timer
	tickAt             time.Time       // deadline of timer
	quiet              map[uint32]bool // attributes changed quietly since their last report
	sent               []Color         // the last outputs, to recognize their echo
}

// New loads the color and StartUpColorTemperatureMireds from storage and applies the
// latter (3.2.7.23); on a bridged Env (endpoint.Env.Bridged) neither it nor the output
// is applied.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, cc.ID), cfg: cfg, features: cfg.Features & Supported,
		minM: cfg.PhysicalMinMireds, maxM: cfg.PhysicalMaxMireds, startUp: cfg.StartUpMireds, quiet: map[uint32]bool{}}
	if s.minM == 0 {
		s.minM = MinMireds
	}
	if s.maxM == 0 || s.maxM > MaxMireds {
		s.maxM = MaxMireds
	}
	s.minM = min(s.minM, s.maxM)
	s.couple = min(max(cfg.CoupleMinMireds, s.minM), s.maxM)
	s.out = endpoint.NewOutlet(env, "color output", cfg.Output)
	s.out.OnRevert(s.revertTo)
	s.info = im.ClusterInfo{ID: cc.ID, Revision: cc.Revision, FeatureMap: uint32(s.features)}
	hs, xy, ct := s.has(cc.FeatureHueSaturation), s.has(cc.FeatureXY), s.has(cc.FeatureColorTemperature)
	present := map[cc.AttributeID]bool{cc.AttributeColorMode: true, cc.AttributeOptions: true, cc.AttributeNumberOfPrimaries: true,
		cc.AttributeEnhancedColorMode: true, cc.AttributeColorCapabilities: true, cc.AttributeRemainingTime: true,
		cc.AttributeCurrentHue: hs, cc.AttributeCurrentSaturation: hs, cc.AttributeCurrentX: xy, cc.AttributeCurrentY: xy,
		cc.AttributeColorTemperatureMireds: ct, cc.AttributeColorTempPhysicalMinMireds: ct, cc.AttributeColorTempPhysicalMaxMireds: ct,
		cc.AttributeCoupleColorTempToLevelMinMireds: ct, cc.AttributeStartUpColorTemperatureMireds: ct}
	for _, a := range cc.Attributes {
		if present[a.ID] {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, c := range cc.Commands {
		ok := false
		switch c.Conformance {
		case "HS":
			ok = hs
		case "XY":
			ok = xy
		case "CT":
			ok = ct
		case "(HS | XY | CT)":
			ok = s.features != 0
		}
		if ok {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	s.start()
	return s
}

func (s *Server) has(f cc.Feature) bool { return s.features&f != 0 }

// supports reports whether a color mode is served (ColorMode, 3.2.7.10).
func (s *Server) supports(m cc.ColorModeEnum) bool {
	switch m {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		return s.has(cc.FeatureHueSaturation)
	case cc.ColorModeCurrentXAndCurrentY:
		return s.has(cc.FeatureXY)
	case cc.ColorModeColorTemperatureMireds:
		return s.has(cc.FeatureColorTemperature)
	}
	return false
}

// initial is the color without storage: Config.Initial, or CHIP's first-boot mode and defaults.
func (s *Server) initial() Color {
	if c, ok := s.cfg.Initial.Get(); ok && s.supports(c.Mode) {
		return s.clamp(c)
	}
	switch {
	case s.has(cc.FeatureHueSaturation):
		return Color{Mode: cc.ColorModeCurrentHueAndCurrentSaturation}
	case s.has(cc.FeatureXY):
		return Color{Mode: cc.ColorModeCurrentXAndCurrentY, X: 0x616B, Y: 0x607D}
	}
	return Color{Mode: cc.ColorModeColorTemperatureMireds, Mireds: min(max(250, s.minM), s.maxM)}
}

// clamp keeps a color in the attribute ranges (3.2.7.2 to 3.2.7.9), with only the fields of
// its mode set.
func (s *Server) clamp(c Color) Color {
	switch c.Mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		return Color{Mode: c.Mode, Hue: min(c.Hue, MaxHue), Saturation: min(c.Saturation, MaxSaturation)}
	case cc.ColorModeCurrentXAndCurrentY:
		return Color{Mode: c.Mode, X: min(c.X, MaxXY), Y: min(c.Y, MaxXY)}
	}
	return Color{Mode: c.Mode, Mireds: min(max(c.Mireds, s.minM), s.maxM)}
}

func (s *Server) load8(a cc.AttributeID) (uint8, bool) {
	v, ok := s.Load(uint32(a))
	if !ok || len(v) != 1 {
		return 0, false
	}
	return v[0], true
}

func (s *Server) load16(a cc.AttributeID) (uint16, bool) {
	v, ok := s.Load(uint32(a))
	if !ok || len(v) != 2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(v), true
}

func stored16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }

func (s *Server) start() {
	c := s.initial()
	if m, ok := s.load8(cc.AttributeEnhancedColorMode); ok && s.supports(cc.ColorModeEnum(m)) {
		if cc.ColorModeEnum(m) != c.Mode { // the stored mode wins over the configured color (CHIP)
			c = Color{Mode: cc.ColorModeEnum(m), X: 0x616B, Y: 0x607D, Mireds: 250}
		}
		switch c.Mode {
		case cc.ColorModeCurrentHueAndCurrentSaturation:
			if v, ok := s.load8(cc.AttributeCurrentHue); ok {
				c.Hue = v
			}
			if v, ok := s.load8(cc.AttributeCurrentSaturation); ok {
				c.Saturation = v
			}
		case cc.ColorModeCurrentXAndCurrentY:
			if v, ok := s.load16(cc.AttributeCurrentX); ok {
				c.X = v
			}
			if v, ok := s.load16(cc.AttributeCurrentY); ok {
				c.Y = v
			}
		case cc.ColorModeColorTemperatureMireds:
			if v, ok := s.load16(cc.AttributeColorTemperatureMireds); ok {
				c.Mireds = v
			}
		}
		c = s.clamp(c)
	}
	s.c = c
	if s.has(cc.FeatureColorTemperature) {
		if v, ok := s.load16(cc.AttributeStartUpColorTemperatureMireds); ok {
			s.startUp = dm.Null[uint16]()
			if v != 0xFFFF {
				s.startUp = dm.NonNull(v)
			}
		}
		// 3.2.7.23: a value in the physical range becomes the color temperature at start;
		// it is stored so a later null start keeps it (CHIP ApplyStartUpColorTemperature).
		if v, ok := s.startUp.Get(); ok && !s.Env.Bridged && v >= s.minM && v <= s.maxM {
			s.c = Color{Mode: cc.ColorModeColorTemperatureMireds, Mireds: v}
			s.persist()
		}
	}
	s.out.Confirm(s.c)
	if !s.Env.Bridged {
		s.send()
	}
}

// Color returns the current color in its mode.
func (s *Server) Color() Color { return s.c }

// Mode returns ColorMode (and EnhancedColorMode, which has the same value here).
func (s *Server) Mode() cc.ColorModeEnum { return s.c.Mode }

// In returns the current color converted to mode, as the attributes of that mode read.
func (s *Server) In(mode cc.ColorModeEnum) Color { return s.c.To(mode, s.minM, s.maxM) }

// RemainingTime returns the RemainingTime attribute (1/10 s).
func (s *Server) RemainingTime() uint16 { return s.remaining }

// Options returns the Options attribute.
func (s *Server) Options() cc.OptionsBitmap { return s.options }

// StartUpMireds returns StartUpColorTemperatureMireds.
func (s *Server) StartUpMireds() dm.Nullable[uint16] { return s.startUp }

// TransitionActive reports whether a movement runs.
func (s *Server) TransitionActive() bool {
	return s.hue.on || s.sat.on || s.x.on || s.y.on || s.ct.on
}

// Stop ends a movement and writes pending values; the endpoint is going away.
func (s *Server) Stop() {
	s.timer.Stop()
	s.Flush()
}

func (s *Server) persist() {
	s.SaveLogged(uint32(cc.AttributeEnhancedColorMode), []byte{byte(s.c.Mode)})
	switch s.c.Mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		s.SaveLogged(uint32(cc.AttributeCurrentHue), []byte{s.c.Hue})
		s.SaveLogged(uint32(cc.AttributeCurrentSaturation), []byte{s.c.Saturation})
	case cc.ColorModeCurrentXAndCurrentY:
		s.SaveLogged(uint32(cc.AttributeCurrentX), stored16(s.c.X))
		s.SaveLogged(uint32(cc.AttributeCurrentY), stored16(s.c.Y))
	case cc.ColorModeColorTemperatureMireds:
		s.SaveLogged(uint32(cc.AttributeColorTemperatureMireds), stored16(s.c.Mireds))
	}
}

// send hands the current color to the output. sent keeps the colors handed over since the
// output was last idle: their echo may still come back in a Report.
func (s *Server) send() {
	if s.cfg.Output == nil {
		return
	}
	if !s.out.Pending() {
		s.sent = s.sent[:0]
	}
	s.sent = append(s.sent, s.c)
	if len(s.sent) > recentSent {
		s.sent = s.sent[1:]
	}
	s.switched = false
	s.out.Send(s.c)
}

// change marks attr changed: quiet ones are reported when their movement ends (the Q quality
// of 3.2.7.2 to 3.2.7.9: at the end of a transition).
func (s *Server) change(attr cc.AttributeID, quiet bool) {
	if quiet {
		s.quiet[uint32(attr)] = true
	} else {
		delete(s.quiet, uint32(attr))
	}
	s.Notify(uint32(attr), quiet)
}

// settle reports attributes changed quietly that have not been reported since.
func (s *Server) settle(attrs ...cc.AttributeID) {
	for _, a := range attrs {
		if s.quiet[uint32(a)] {
			s.change(a, false)
		}
	}
}

// setRemaining stores RemainingTime with CHIP's reporting rule (3.2.7.4): reaching 0,
// rising from 0 past 10, or a command changing it by more than 10.
func (s *Server) setRemaining(v uint16, command bool) {
	if v == s.remaining {
		return
	}
	d := int(v) - int(s.remaining)
	report := v == 0 || s.remaining == 0 && v > reportDelta || command && (d > reportDelta || d < -reportDelta)
	s.remaining = v
	s.Notify(uint32(cc.AttributeRemainingTime), !report)
}

func tenths(d time.Duration) uint16 {
	if d < 0 {
		return indefinite
	}
	return uint16(min(d/(100*time.Millisecond), maxTransition))
}

// switchMode converts the color to mode (3.2.8.2); the mode attributes (3.2.7.10, 3.2.7.13)
// are reported.
func (s *Server) switchMode(mode cc.ColorModeEnum) {
	if s.c.Mode == mode {
		return
	}
	s.c = s.c.To(mode, s.minM, s.maxM)
	switch mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		s.change(cc.AttributeCurrentHue, true)
		s.change(cc.AttributeCurrentSaturation, true)
	case cc.ColorModeCurrentXAndCurrentY:
		s.change(cc.AttributeCurrentX, true)
		s.change(cc.AttributeCurrentY, true)
	case cc.ColorModeColorTemperatureMireds:
		s.change(cc.AttributeColorTemperatureMireds, true)
	}
	s.Notify(uint32(cc.AttributeColorMode), false)
	s.Notify(uint32(cc.AttributeEnhancedColorMode), false)
	s.switched = true // the output gets the new mode even when the color stays
}

// executeIfOff is the Options processing of 3.2.8.3.
func (s *Server) executeIfOff(mask, override cc.OptionsBitmap) bool {
	if s.cfg.OnOff == nil || s.cfg.OnOff.OnOff() {
		return true
	}
	return (s.options&^mask|override&mask)&cc.OptionsExecuteIfOff != 0
}

// colorAttrs are the attributes a movement changes quietly.
var colorAttrs = []cc.AttributeID{cc.AttributeCurrentHue, cc.AttributeCurrentSaturation, cc.AttributeCurrentX,
	cc.AttributeCurrentY, cc.AttributeColorTemperatureMireds}

// clearAxes drops every movement; values it changed quietly are reported, its end.
func (s *Server) clearAxes() {
	if s.TransitionActive() {
		s.settle(colorAttrs...)
	}
	s.hue, s.sat, s.x, s.y, s.ct = axis{}, axis{}, axis{}, axis{}, axis{}
	s.timer.Stop()
}

// freeze stops a running movement where it is: the values are reported and stored.
// It reports whether one ran (an idle stop writes nothing).
func (s *Server) freeze() bool {
	if !s.TransitionActive() {
		return false
	}
	s.clearAxes()
	s.persist()
	return true
}

// run applies the movement at the current time and keeps ticking while it lasts.
func (s *Server) run() { s.tick() }

func (s *Server) tick() {
	now := s.Env.Clock.Now()
	was := s.TransitionActive()
	changed := false
	if s.hue.on {
		v, done := s.hue.at(now)
		h := uint8(min(uint16(v)>>8, MaxHue))
		changed = s.set8(&s.c.Hue, h, cc.AttributeCurrentHue, done) || changed
		s.hue.on = !done
	}
	if s.sat.on {
		v, done := s.sat.at(now)
		changed = s.set8(&s.c.Saturation, uint8(v), cc.AttributeCurrentSaturation, done) || changed
		s.sat.on = !done
	}
	if s.x.on || s.y.on {
		vx, dx := s.x.at(now)
		vy, dy := s.y.at(now)
		done := (dx || !s.x.on) && (dy || !s.y.on) // XY reports when both arrive
		if s.x.on {
			changed = s.set16(&s.c.X, uint16(vx), cc.AttributeCurrentX, done) || changed
		}
		if s.y.on {
			changed = s.set16(&s.c.Y, uint16(vy), cc.AttributeCurrentY, done) || changed
		}
		if done {
			s.x.on, s.y.on = false, false
		}
	}
	if s.ct.on {
		v, done := s.ct.at(now)
		changed = s.set16(&s.c.Mireds, uint16(v), cc.AttributeColorTemperatureMireds, done) || changed
		s.ct.on = !done
	}
	var rem time.Duration
	next := tick
	for _, a := range []*axis{&s.hue, &s.sat, &s.x, &s.y, &s.ct} {
		if !a.on {
			continue
		}
		l := a.left(now)
		if l < 0 || rem < 0 {
			rem = -1
		} else {
			rem = max(rem, l)
		}
		if l > 0 {
			next = min(next, l) // land on the end, not on the tick after it
		}
	}
	s.setRemaining(tenths(rem), false)
	if changed || s.switched {
		s.send()
	}
	if s.TransitionActive() {
		// A command between ticks keeps the earlier deadline: frequent commands must not
		// hold back the steps (matter.js "keeps moving hue while saturation commands arrive").
		if at := now.Add(next); !s.timer.Active() || at.Before(s.tickAt) {
			s.timer.Stop()
			s.tickAt = at
			s.timer = s.Env.AfterFunc(next, s.tick)
		}
	} else if was {
		s.persist() // settled values are stored, steps are not (CHIP PersistCurrentColor)
	}
}

// set8 and set16 set a color attribute; it is reportable at the end of its movement.
func (s *Server) set8(p *uint8, v uint8, attr cc.AttributeID, done bool) bool {
	if *p == v {
		if done {
			s.settle(attr)
		}
		return false
	}
	*p = v
	s.change(attr, !done)
	return true
}

func (s *Server) set16(p *uint16, v uint16, attr cc.AttributeID, done bool) bool {
	if *p == v {
		if done {
			s.settle(attr)
		}
		return false
	}
	*p = v
	s.change(attr, !done)
	return true
}

// begin starts a; a movement it replaces has ended, so its quiet values are reported.
func (s *Server) begin(a *axis, start, delta int32, dur time.Duration) {
	if a.on {
		s.settle(s.attrOf(a))
	}
	*a = axis{on: true, t0: s.Env.Clock.Now(), start: start, delta: delta, dur: dur}
}

func (s *Server) attrOf(a *axis) cc.AttributeID {
	switch a {
	case &s.hue:
		return cc.AttributeCurrentHue
	case &s.sat:
		return cc.AttributeCurrentSaturation
	case &s.x:
		return cc.AttributeCurrentX
	case &s.y:
		return cc.AttributeCurrentY
	}
	return cc.AttributeColorTemperatureMireds
}

// keepHS drops the movements that are not hue or saturation (a new HS command keeps the
// other HS axis running, 3.2.5.2).
func (s *Server) keepHS() {
	if s.x.on || s.y.on || s.ct.on {
		s.settle(colorAttrs...)
	}
	s.x, s.y, s.ct = axis{}, axis{}, axis{}
}

func ds(v uint16) time.Duration { return time.Duration(v) * 100 * time.Millisecond }

func validMove(m cc.MoveModeEnum) bool {
	return m == cc.MoveModeStop || m == cc.MoveModeUp || m == cc.MoveModeDown
}

func validStep(m cc.StepModeEnum) bool { return m == cc.StepModeUp || m == cc.StepModeDown }

// hueArc is the signed 16-bit arc from start to target in direction dir (3.2.8.4.2):
// an exact half circle goes up.
func hueArc(start, target uint16, dir cc.DirectionEnum) int32 {
	upArc := int32(target - start)
	up := false
	switch dir {
	case cc.DirectionUp:
		up = true
	case cc.DirectionShortest:
		up = upArc <= 0x8000
	case cc.DirectionLongest:
		up = upArc >= 0x8000
	}
	if up {
		return upArc
	}
	return upArc - 0x10000
}

// MoveToHue is the MoveToHue command (3.2.8.4).
func (s *Server) MoveToHue(hue uint8, dir cc.DirectionEnum, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case dir > cc.DirectionDown:
		return im.InvalidCommand
	case tt > maxTransition, hue > MaxHue:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	start := uint16(s.c.Hue) << 8
	s.begin(&s.hue, int32(start), hueArc(start, uint16(hue)<<8, dir), ds(tt))
	s.setRemaining(tt, true)
	s.run()
	return nil
}

// stopHS is the Stop of MoveHue and MoveSaturation: hue and saturation stop (3.2.8.5, 3.2.8.8).
func (s *Server) stopHS() {
	if s.hue.on || s.sat.on {
		s.freeze()
		s.setRemaining(0, false)
	}
}

// MoveHue is the MoveHue command (3.2.8.5); rate is hue units per second.
func (s *Server) MoveHue(mode cc.MoveModeEnum, rate uint8, mask, override cc.OptionsBitmap) error {
	switch {
	case !validMove(mode), rate == 0 && mode != cc.MoveModeStop:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	case mode == cc.MoveModeStop:
		s.stopHS()
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	d := int32(rate) << 8
	if mode == cc.MoveModeDown {
		d = -d
	}
	s.begin(&s.hue, int32(s.c.Hue)<<8, d, 0)
	s.hue.rate = true
	s.setRemaining(indefinite, true)
	s.run()
	return nil
}

// StepHue is the StepHue command (3.2.8.6); the hue wraps around.
func (s *Server) StepHue(mode cc.StepModeEnum, size, tt uint8, mask, override cc.OptionsBitmap) error {
	switch {
	case !validStep(mode), size == 0:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	d := int32(size) << 8
	if mode == cc.StepModeDown {
		d = -d
	}
	s.begin(&s.hue, int32(s.c.Hue)<<8, d, ds(uint16(tt)))
	s.setRemaining(uint16(tt), true)
	s.run()
	return nil
}

// MoveToSaturation is the MoveToSaturation command (3.2.8.7).
func (s *Server) MoveToSaturation(sat uint8, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case sat > MaxSaturation, tt > maxTransition:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	s.begin(&s.sat, int32(s.c.Saturation), int32(sat)-int32(s.c.Saturation), ds(tt))
	s.setRemaining(tenths(ds(tt)), true)
	s.run()
	return nil
}

// MoveSaturation is the MoveSaturation command (3.2.8.8); rate is units per second.
func (s *Server) MoveSaturation(mode cc.MoveModeEnum, rate uint8, mask, override cc.OptionsBitmap) error {
	switch {
	case !validMove(mode), rate == 0 && mode != cc.MoveModeStop:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	case mode == cc.MoveModeStop:
		s.stopHS()
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	start, target := int32(s.c.Saturation), int32(0)
	if mode == cc.MoveModeUp {
		target = MaxSaturation
	}
	dur := time.Duration(abs(target-start)) * time.Second / time.Duration(rate)
	dur = dur / time.Millisecond * time.Millisecond // CHIP's ms resolution
	s.begin(&s.sat, start, target-start, dur)
	s.setRemaining(tenths(dur), true)
	s.run()
	return nil
}

// StepSaturation is the StepSaturation command (3.2.8.9).
func (s *Server) StepSaturation(mode cc.StepModeEnum, size, tt uint8, mask, override cc.OptionsBitmap) error {
	switch {
	case !validStep(mode), size == 0:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.keepHS()
	start := int32(s.c.Saturation)
	d := int32(size)
	if mode == cc.StepModeDown {
		d = -d
	}
	target := min(max(start+d, 0), MaxSaturation)
	s.begin(&s.sat, start, target-start, ds(uint16(tt)))
	s.setRemaining(uint16(tt), true)
	s.run()
	return nil
}

// MoveToHueAndSaturation is the MoveToHueAndSaturation command (3.2.8.10); the hue
// takes the shortest way.
func (s *Server) MoveToHueAndSaturation(hue, sat uint8, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case hue > MaxHue, sat > MaxSaturation, tt > maxTransition:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentHueAndCurrentSaturation)
	s.moveHS(hue, sat, ds(tt))
	return nil
}

func (s *Server) moveHS(hue, sat uint8, d time.Duration) {
	s.clearAxes()
	start := uint16(s.c.Hue) << 8
	s.begin(&s.hue, int32(start), hueArc(start, uint16(hue)<<8, cc.DirectionShortest), d)
	s.begin(&s.sat, int32(s.c.Saturation), int32(sat)-int32(s.c.Saturation), d)
	s.setRemaining(tenths(d), true)
	s.run()
}

// MoveToColor is the MoveToColor command (3.2.8.11).
func (s *Server) MoveToColor(x, y, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case x > MaxXY, y > MaxXY, tt > maxTransition:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentXAndCurrentY)
	s.moveXY(x, y, ds(tt), ds(tt))
	return nil
}

func (s *Server) moveXY(x, y uint16, dx, dy time.Duration) {
	s.clearAxes()
	s.begin(&s.x, int32(s.c.X), int32(x)-int32(s.c.X), dx)
	s.begin(&s.y, int32(s.c.Y), int32(y)-int32(s.c.Y), dy)
	s.setRemaining(tenths(max(dx, dy)), true)
	s.run()
}

// MoveColor is the MoveColor command (3.2.8.12): units per second toward the edge of
// the xy range; both rates 0 stop any movement.
func (s *Server) MoveColor(rx, ry int16, mask, override cc.OptionsBitmap) error {
	if !s.executeIfOff(mask, override) {
		return nil
	}
	if rx == 0 && ry == 0 {
		s.freeze()
		s.setRemaining(0, false)
		return nil
	}
	s.switchMode(cc.ColorModeCurrentXAndCurrentY)
	end := func(cur uint16, r int16) (uint16, time.Duration) {
		t := cur
		switch {
		case r > 0:
			t = MaxXY
		case r < 0:
			t = 0
		default:
			return t, 0
		}
		d := time.Duration(abs(int32(t)-int32(cur))) * time.Second / time.Duration(abs(int32(r)))
		return t, d / time.Millisecond * time.Millisecond
	}
	tx, dx := end(s.c.X, rx)
	ty, dy := end(s.c.Y, ry)
	s.moveXY(tx, ty, dx, dy)
	return nil
}

// StepColor is the StepColor command (3.2.8.13).
func (s *Server) StepColor(sx, sy int16, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case sx == 0 && sy == 0:
		return im.InvalidCommand
	case tt > maxTransition:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeCurrentXAndCurrentY)
	tx := uint16(min(max(int32(s.c.X)+int32(sx), 0), MaxXY))
	ty := uint16(min(max(int32(s.c.Y)+int32(sy), 0), MaxXY))
	s.moveXY(tx, ty, ds(tt), ds(tt))
	return nil
}

// MoveToColorTemperature is the MoveToColorTemperature command (3.2.8.14); the target
// is clamped to the physical range.
func (s *Server) MoveToColorTemperature(m, tt uint16, mask, override cc.OptionsBitmap) error {
	switch {
	case m > MaxMireds, tt > maxTransition:
		return im.ConstraintError
	case !s.executeIfOff(mask, override):
		return nil
	}
	s.switchMode(cc.ColorModeColorTemperatureMireds)
	s.moveCT(m, ds(tt))
	return nil
}

func (s *Server) moveCT(m uint16, d time.Duration) {
	s.clearAxes()
	m = min(max(m, s.minM), s.maxM)
	s.begin(&s.ct, int32(s.c.Mireds), int32(m)-int32(s.c.Mireds), d)
	s.setRemaining(tenths(d), true)
	s.run()
}

// ctBounds are the limits of a CT move or step: a field of 0 is the physical limit,
// another value is clamped into the physical range (3.2.8.21.3, 3.2.8.21.4); both bounds stay
// in it (CHIP clamps each on one side only, so a field beyond the range leaves it).
func (s *Server) ctBounds(minF, maxF uint16) (uint16, uint16) {
	lo, hi := s.minM, s.maxM
	if minF != 0 {
		lo = min(max(minF, s.minM), s.maxM)
	}
	if maxF != 0 {
		hi = min(max(maxF, s.minM), s.maxM)
	}
	return lo, hi
}

func ctFields(minF, maxF uint16) error {
	if minF > MaxMireds || maxF > MaxMireds || minF != 0 && maxF != 0 && minF > maxF {
		return im.ConstraintError
	}
	return nil
}

// MoveColorTemperature is the MoveColorTemperature command (3.2.8.21); rate is mireds
// per second.
func (s *Server) MoveColorTemperature(mode cc.MoveModeEnum, rate, minF, maxF uint16, mask, override cc.OptionsBitmap) error {
	if err := ctFields(minF, maxF); err != nil {
		return err
	}
	switch {
	case !validMove(mode), rate == 0 && mode != cc.MoveModeStop:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	case mode == cc.MoveModeStop:
		if s.ct.on {
			s.freeze()
		}
		s.setRemaining(0, false)
		return nil
	}
	lo, hi := s.ctBounds(minF, maxF)
	s.switchMode(cc.ColorModeColorTemperatureMireds)
	cur := s.c.Mireds
	target := min(lo, cur) // a move never goes against its direction
	if mode == cc.MoveModeUp {
		target = max(hi, cur)
	}
	d := time.Duration(abs(int32(target)-int32(cur))) * time.Second / time.Duration(rate)
	d = d / time.Millisecond * time.Millisecond
	s.clearAxes()
	s.begin(&s.ct, int32(cur), int32(target)-int32(cur), d)
	s.setRemaining(tenths(d), true)
	s.run()
	return nil
}

// StepColorTemperature is the StepColorTemperature command (3.2.8.22).
func (s *Server) StepColorTemperature(mode cc.StepModeEnum, size, tt, minF, maxF uint16, mask, override cc.OptionsBitmap) error {
	if err := ctFields(minF, maxF); err != nil {
		return err
	}
	switch {
	case tt > maxTransition:
		return im.ConstraintError
	case !validStep(mode), size == 0:
		return im.InvalidCommand
	case !s.executeIfOff(mask, override):
		return nil
	}
	lo, hi := s.ctBounds(minF, maxF)
	s.switchMode(cc.ColorModeColorTemperatureMireds)
	cur := int32(s.c.Mireds)
	var target int32
	if mode == cc.StepModeUp { // never against the step's direction
		target = max(min(cur+int32(size), int32(hi)), cur)
	} else {
		target = min(max(cur-int32(size), int32(lo)), cur)
	}
	s.clearAxes()
	s.begin(&s.ct, cur, target-cur, ds(tt))
	s.setRemaining(tt, true)
	s.run()
	return nil
}

// StopMoveStep is the StopMoveStep command (3.2.8.20).
func (s *Server) StopMoveStep(mask, override cc.OptionsBitmap) error {
	if !s.executeIfOff(mask, override) {
		return nil
	}
	s.freeze()
	s.setRemaining(0, false)
	return nil
}

// CoupleColorTempToLevel follows a CurrentLevel change of Level Control whose Options
// has CoupleColorTempToLevel (3.2.7.22, Level Control 1.6.6.9): level 254 is
// CoupleColorTempToLevelMinMireds, low levels the physical maximum. Only in CT mode.
func (s *Server) CoupleColorTempToLevel(level uint8) {
	if s.c.Mode != cc.ColorModeColorTemperatureMireds || s.couple > s.maxM {
		return
	}
	var m uint16
	switch {
	case level <= 1:
		m = s.maxM
	case level >= 254:
		m = s.couple
	default:
		m = s.maxM - uint16(uint32(s.maxM-s.couple)*uint32(level)/254)
	}
	all := cc.OptionsExecuteIfOff
	_ = s.MoveToColorTemperature(m, 0, all, all)
}

// Report sets the color to what the application observed; safe from any goroutine.
// The output is not told and a running movement stops. A color the server sent itself
// (or one within 2 of it in each RGB channel) is its echo and changes nothing.
func (s *Server) Report(c Color) error {
	return s.Env.Run(func() { s.report(c) })
}

// ReportHueSat reports a hue and saturation (0..254); safe from any goroutine.
func (s *Server) ReportHueSat(hue, sat uint8) error {
	return s.Report(Color{Mode: cc.ColorModeCurrentHueAndCurrentSaturation, Hue: hue, Saturation: sat})
}

// ReportXY reports a CIE xy color; safe from any goroutine.
func (s *Server) ReportXY(x, y uint16) error {
	return s.Report(Color{Mode: cc.ColorModeCurrentXAndCurrentY, X: x, Y: y})
}

// ReportColorTemperature reports a color temperature in mireds (clamped to the physical
// range); safe from any goroutine.
func (s *Server) ReportColorTemperature(mireds uint16) error {
	return s.Report(Color{Mode: cc.ColorModeColorTemperatureMireds, Mireds: mireds})
}

func (s *Server) report(c Color) {
	if !s.supports(c.Mode) {
		c = c.To(s.c.Mode, s.minM, s.maxM)
	}
	c = s.clamp(c)
	s.out.Confirm(c)
	if s.echo(c) {
		return
	}
	s.sent = nil
	s.setColor(c)
}

// echo reports whether c is the current color, or a color still on its way to the output
// (within 2 per RGB channel: the application may read it back converted). Once the output
// is idle what it reports is the device's state, a change back to an earlier color too. A
// report in another mode than the current one is compared by RGB, one in the same mode exactly.
func (s *Server) echo(c Color) bool {
	if c == s.c || c.Mode != s.c.Mode && same(c, s.c) {
		return true
	}
	return s.out.Pending() && slices.ContainsFunc(s.sent, func(o Color) bool { return same(c, o) })
}

func same(a, b Color) bool {
	if a == b {
		return true
	}
	ar, ag, ab := a.RGB()
	br, bg, bb := b.RGB()
	near := func(u, v uint8) bool { return abs(int32(u)-int32(v)) <= 2 }
	return near(ar, br) && near(ag, bg) && near(ab, bb)
}

// revertTo puts the color back to the last one the output took, after it failed.
func (s *Server) revertTo(c Color) {
	s.sent = nil
	s.setColor(c)
}

// setColor sets the color without the output (Report, a revert): a movement stops, the
// changes are reported and stored.
func (s *Server) setColor(c Color) {
	s.clearAxes()
	s.setRemaining(0, false)
	s.switchMode(c.Mode)
	switch c.Mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		s.set8(&s.c.Hue, c.Hue, cc.AttributeCurrentHue, true)
		s.set8(&s.c.Saturation, c.Saturation, cc.AttributeCurrentSaturation, true)
	case cc.ColorModeCurrentXAndCurrentY:
		s.set16(&s.c.X, c.X, cc.AttributeCurrentX, true)
		s.set16(&s.c.Y, c.Y, cc.AttributeCurrentY, true)
	case cc.ColorModeColorTemperatureMireds:
		s.set16(&s.c.Mireds, c.Mireds, cc.AttributeColorTemperatureMireds, true)
	}
	s.switched = false // the device is in that mode already
	s.persist()
}

func abs(v int32) int32 {
	if v < 0 {
		return -v
	}
	return v
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) present(attr uint32) bool {
	return slices.ContainsFunc(s.info.Attributes, func(a im.AttributeInfo) bool { return a.ID == attr })
}

// Read serves the color attributes of every supported mode; those of another mode than
// the current one are its conversion (3.2.8.2; CHIP converts through its delegate).
func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	if !s.present(attr) {
		return im.UnsupportedAttribute
	}
	switch cc.AttributeID(attr) {
	case cc.AttributeCurrentHue:
		w.Uint(t, uint64(s.In(cc.ColorModeCurrentHueAndCurrentSaturation).Hue))
	case cc.AttributeCurrentSaturation:
		w.Uint(t, uint64(s.In(cc.ColorModeCurrentHueAndCurrentSaturation).Saturation))
	case cc.AttributeCurrentX:
		w.Uint(t, uint64(s.In(cc.ColorModeCurrentXAndCurrentY).X))
	case cc.AttributeCurrentY:
		w.Uint(t, uint64(s.In(cc.ColorModeCurrentXAndCurrentY).Y))
	case cc.AttributeColorTemperatureMireds:
		w.Uint(t, uint64(s.In(cc.ColorModeColorTemperatureMireds).Mireds))
	case cc.AttributeRemainingTime:
		w.Uint(t, uint64(s.remaining))
	case cc.AttributeColorMode, cc.AttributeEnhancedColorMode:
		w.Uint(t, uint64(s.c.Mode))
	case cc.AttributeOptions:
		w.Uint(t, uint64(s.options))
	case cc.AttributeNumberOfPrimaries:
		w.Null(t) // primaries are not described (CHIP without StaticConfig)
	case cc.AttributeColorCapabilities:
		w.Uint(t, uint64(s.features))
	case cc.AttributeColorTempPhysicalMinMireds:
		w.Uint(t, uint64(s.minM))
	case cc.AttributeColorTempPhysicalMaxMireds:
		w.Uint(t, uint64(s.maxM))
	case cc.AttributeCoupleColorTempToLevelMinMireds:
		w.Uint(t, uint64(s.couple))
	case cc.AttributeStartUpColorTemperatureMireds:
		endpoint.PutNullable16(w, t, s.startUp)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if !s.present(attr) {
		return im.UnsupportedAttribute
	}
	switch cc.AttributeID(attr) {
	case cc.AttributeOptions:
		v, err := endpoint.DecodeUint(r, 0xFF)
		if err != nil {
			return err
		}
		if o := cc.OptionsBitmap(v); o != s.options { // reserved bits are kept (CHIP)
			s.options = o
			s.Notify(attr, false)
		}
		return nil
	case cc.AttributeStartUpColorTemperatureMireds:
		v, err := endpoint.DecodeNullableUint(r, 0xFFFE)
		if err != nil {
			return err
		}
		n := dm.Null[uint16]()
		if x, ok := v.Get(); ok {
			if x < MinMireds || x > MaxMireds {
				return im.ConstraintError
			}
			n = dm.NonNull(uint16(x))
		}
		return s.SetStartUpMireds(n)
	}
	return im.UnsupportedWrite
}

// SetStartUpMireds sets and stores StartUpColorTemperatureMireds; it takes effect at the
// next start (3.2.7.23).
func (s *Server) SetStartUpMireds(v dm.Nullable[uint16]) error {
	if v == s.startUp {
		return nil
	}
	b := uint16(0xFFFF)
	if x, ok := v.Get(); ok {
		b = x
	}
	if err := s.Save(uint32(cc.AttributeStartUpColorTemperatureMireds), stored16(b)); err != nil {
		return err
	}
	s.startUp = v
	s.Notify(uint32(cc.AttributeStartUpColorTemperatureMireds), false)
	return nil
}

// Invoke answers after the output took the values the command set at once; a
// transition is answered at its start, its steps are not waited for.
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	return s.Env.Command(ctx, func() (im.Response, error) { return im.Response{}, s.invoke(cmd, r) })
}

func (s *Server) accepts(cmd uint32) bool {
	return slices.ContainsFunc(s.info.Accepted, func(c im.CommandInfo) bool { return c.ID == cmd })
}

func (s *Server) invoke(cmd uint32, r *tlv.Reader) error {
	if !s.accepts(cmd) {
		return im.UnsupportedCommand
	}
	switch cc.CommandID(cmd) {
	case cc.CommandMoveToHue:
		var q cc.MoveToHueRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveToHue(q.Hue, q.Direction, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveHue:
		var q cc.MoveHueRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveHue(q.MoveMode, q.Rate, q.OptionsMask, q.OptionsOverride)
	case cc.CommandStepHue:
		var q cc.StepHueRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.StepHue(q.StepMode, q.StepSize, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveToSaturation:
		var q cc.MoveToSaturationRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveToSaturation(q.Saturation, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveSaturation:
		var q cc.MoveSaturationRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveSaturation(q.MoveMode, q.Rate, q.OptionsMask, q.OptionsOverride)
	case cc.CommandStepSaturation:
		var q cc.StepSaturationRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.StepSaturation(q.StepMode, q.StepSize, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveToHueAndSaturation:
		var q cc.MoveToHueAndSaturationRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveToHueAndSaturation(q.Hue, q.Saturation, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveToColor:
		var q cc.MoveToColorRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveToColor(q.ColorX, q.ColorY, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveColor:
		var q cc.MoveColorRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveColor(q.RateX, q.RateY, q.OptionsMask, q.OptionsOverride)
	case cc.CommandStepColor:
		var q cc.StepColorRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.StepColor(q.StepX, q.StepY, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveToColorTemperature:
		var q cc.MoveToColorTemperatureRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveToColorTemperature(q.ColorTemperatureMireds, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
	case cc.CommandMoveColorTemperature:
		var q cc.MoveColorTemperatureRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.MoveColorTemperature(q.MoveMode, q.Rate, q.ColorTemperatureMinimumMireds, q.ColorTemperatureMaximumMireds,
			q.OptionsMask, q.OptionsOverride)
	case cc.CommandStepColorTemperature:
		var q cc.StepColorTemperatureRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.StepColorTemperature(q.StepMode, q.StepSize, q.TransitionTime, q.ColorTemperatureMinimumMireds,
			q.ColorTemperatureMaximumMireds, q.OptionsMask, q.OptionsOverride)
	case cc.CommandStopMoveStep:
		var q cc.StopMoveStepRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.StopMoveStep(q.OptionsMask, q.OptionsOverride)
	}
	return im.UnsupportedCommand
}

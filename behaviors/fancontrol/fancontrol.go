// Package fancontrol is the Fan Control cluster server (Application Cluster Specification
// 1.4.2, 4.4) with the MultiSpeed, Auto and Step features: FanMode (persisted),
// FanModeSequence, PercentSetting, PercentCurrent, SpeedMax, SpeedSetting, SpeedCurrent and
// the Step command. Behaviour follows connectedhomeip FanControlCluster.cpp and, for Step with MultiSpeed,
// examples/all-clusters-app fan-stub.cpp (commit 3e201930); matter.js counterpart:
// behaviors/fan-control. CONFORMANCE.md lists the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop
// unless their comment says otherwise.
package fancontrol

import (
	"fmt"
	"slices"

	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Setting is what the fan is asked to run at: the mode, PercentSetting (null in Auto) and,
// with MultiSpeed, SpeedSetting (null in Auto, else null without MultiSpeed).
type Setting struct {
	Mode    fc.FanModeEnum
	Percent dm.Nullable[uint8]
	Speed   dm.Nullable[uint8]
}

// Config configures the server.
type Config struct {
	// Sequence is FanModeSequence; the Auto sequences set the Auto feature.
	Sequence fc.FanModeSequenceEnum
	// SpeedMax above 0 sets the MultiSpeed feature with speeds 1..SpeedMax (at most 100).
	SpeedMax uint8
	Step     bool           // Step feature and command
	FanMode  fc.FanModeEnum // default when nothing is stored
	// Output gets every new Setting, also the one at start (not on a bridged Env), outside the
	// loop. When it returns nil, PercentCurrent and SpeedCurrent follow the setting (not in Auto).
	Output func(Setting) error
}

// Server is the Fan Control cluster server.
type Server struct {
	endpoint.Base
	cfg  Config
	info im.ClusterInfo
	out  *endpoint.Outlet[Setting]

	mode           fc.FanModeEnum
	percent        dm.Nullable[uint8]
	speed          dm.Nullable[uint8]
	percentCurrent uint8
	speedCurrent   uint8
}

// New loads FanMode and PercentSetting from storage and drives the output with them, except on
// a bridged Env (endpoint.Env.Bridged). A stored mode the sequence does not allow becomes Off.
func New(env *endpoint.Env, cfg Config) *Server {
	cfg.SpeedMax = min(cfg.SpeedMax, 100)
	s := &Server{Base: endpoint.NewBase(env, fc.ID), cfg: cfg, percent: dm.NonNull[uint8](0)}
	if s.multiSpeed() {
		s.speed = dm.NonNull[uint8](0)
	}
	s.out = endpoint.NewOutlet(env, "fan output", cfg.Output)
	s.out.OnRevert(s.apply)
	s.out.OnConfirm(s.follow)
	s.info = im.ClusterInfo{ID: fc.ID, Revision: fc.Revision}
	if s.auto() {
		s.info.FeatureMap |= uint32(fc.FeatureAuto)
	}
	if s.multiSpeed() {
		s.info.FeatureMap |= uint32(fc.FeatureMultiSpeed)
	}
	if cfg.Step {
		s.info.FeatureMap |= uint32(fc.FeatureStep)
		for _, c := range fc.Commands {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	for _, a := range fc.Attributes {
		if a.Conformance == "M" || a.Conformance == "SPD" && s.multiSpeed() {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	s.start()
	return s
}

func (s *Server) multiSpeed() bool { return s.cfg.SpeedMax > 0 }

func (s *Server) auto() bool {
	switch s.cfg.Sequence {
	case fc.FanModeSequenceOffLowMedHighAuto, fc.FanModeSequenceOffLowHighAuto, fc.FanModeSequenceOffHighAuto:
		return true
	}
	return false
}

func (s *Server) start() {
	mode := s.cfg.FanMode
	if v, ok := s.Load(uint32(fc.AttributeFanMode)); ok && len(v) == 1 {
		mode = fc.FanModeEnum(v[0])
	}
	if mode = s.normalize(mode); !s.allowed(mode) {
		mode = fc.FanModeOff
	}
	set := s.modeSetting(mode)
	if v, ok := s.Load8(uint32(fc.AttributePercentSetting)); ok {
		if p, set2 := v.Get(); set2 && p > 0 && p <= 100 && s.modeFor(p) == mode {
			set = s.percentSetting(p)
		}
	}
	s.apply(set)
	s.out.Confirm(set)
	if !s.Env.Bridged {
		s.out.Send(set)
	}
}

// normalize maps the deprecated On and Smart modes (CHIP SetFanMode).
func (s *Server) normalize(m fc.FanModeEnum) fc.FanModeEnum {
	switch m {
	case fc.FanModeOn:
		return fc.FanModeHigh
	case fc.FanModeSmart:
		if s.auto() {
			return fc.FanModeAuto
		}
		return fc.FanModeHigh
	}
	return m
}

// allowed reports whether FanModeSequence offers m (CHIP IsFanModeSupportedBySequence).
func (s *Server) allowed(m fc.FanModeEnum) bool {
	switch m {
	case fc.FanModeOff, fc.FanModeHigh:
		return true
	case fc.FanModeLow:
		return s.cfg.Sequence != fc.FanModeSequenceOffHigh && s.cfg.Sequence != fc.FanModeSequenceOffHighAuto
	case fc.FanModeMedium:
		return s.cfg.Sequence == fc.FanModeSequenceOffLowMedHigh || s.cfg.Sequence == fc.FanModeSequenceOffLowMedHighAuto
	case fc.FanModeAuto:
		return s.auto()
	}
	return false
}

// modeSetting is the setting a FanMode write leads to (CHIP ApplyFanModeSideEffects).
func (s *Server) modeSetting(m fc.FanModeEnum) Setting {
	var p, sp uint8
	switch m {
	case fc.FanModeAuto:
		return Setting{Mode: m}
	case fc.FanModeLow:
		p, sp = 33, 1
	case fc.FanModeMedium:
		p, sp = 66, max(1, uint8((uint16(s.cfg.SpeedMax)+1)/2))
	case fc.FanModeHigh:
		p, sp = 100, s.cfg.SpeedMax
	}
	return s.with(m, p, sp)
}

func (s *Server) with(m fc.FanModeEnum, p, sp uint8) Setting {
	set := Setting{Mode: m, Percent: dm.NonNull(p)}
	if s.multiSpeed() {
		set.Speed = dm.NonNull(sp)
	}
	return set
}

// modeFor maps a non-zero percent to a mode of the sequence (CHIP ComputeFanModeFromPercent).
func (s *Server) modeFor(p uint8) fc.FanModeEnum {
	switch {
	case p == 0:
		return fc.FanModeOff
	case s.allowed(fc.FanModeMedium):
		if p <= 33 {
			return fc.FanModeLow
		}
		if p <= 66 {
			return fc.FanModeMedium
		}
	case s.allowed(fc.FanModeLow):
		if p <= 50 {
			return fc.FanModeLow
		}
	}
	return fc.FanModeHigh
}

// percentSetting is the setting a PercentSetting write leads to (CHIP ApplyPercentSettingChanged).
func (s *Server) percentSetting(p uint8) Setting {
	if p == 0 {
		return s.modeSetting(fc.FanModeOff)
	}
	return s.with(s.modeFor(p), p, uint8((uint16(s.cfg.SpeedMax)*uint16(p)+99)/100))
}

// speedSetting is the setting a SpeedSetting write leads to (CHIP ApplySpeedSettingChanged).
func (s *Server) speedSetting(sp uint8) Setting {
	if sp == 0 {
		return s.modeSetting(fc.FanModeOff)
	}
	p := uint8(uint16(sp) * 100 / uint16(s.cfg.SpeedMax))
	return s.with(s.modeFor(p), p, sp)
}

// FanMode returns the FanMode attribute.
func (s *Server) FanMode() fc.FanModeEnum { return s.mode }

// PercentSetting returns the PercentSetting attribute.
func (s *Server) PercentSetting() dm.Nullable[uint8] { return s.percent }

// SpeedSetting returns the SpeedSetting attribute (null without MultiSpeed).
func (s *Server) SpeedSetting() dm.Nullable[uint8] { return s.speed }

// PercentCurrent returns the PercentCurrent attribute.
func (s *Server) PercentCurrent() uint8 { return s.percentCurrent }

// SpeedCurrent returns the SpeedCurrent attribute.
func (s *Server) SpeedCurrent() uint8 { return s.speedCurrent }

// Setting returns FanMode, PercentSetting and SpeedSetting.
func (s *Server) Setting() Setting { return Setting{Mode: s.mode, Percent: s.percent, Speed: s.speed} }

// apply sets the three setting attributes, reporting and persisting what changed.
func (s *Server) apply(set Setting) {
	if s.mode != set.Mode {
		s.mode = set.Mode
		s.Notify(uint32(fc.AttributeFanMode), false)
		s.SaveLogged(uint32(fc.AttributeFanMode), []byte{byte(set.Mode)})
	}
	if s.percent != set.Percent {
		s.percent = set.Percent
		s.Notify(uint32(fc.AttributePercentSetting), false)
		s.SaveLogged(uint32(fc.AttributePercentSetting), endpoint.Stored8(set.Percent))
	}
	if s.multiSpeed() && s.speed != set.Speed {
		s.speed = set.Speed
		s.Notify(uint32(fc.AttributeSpeedSetting), false)
	}
}

// change applies a setting from the cluster and hands it to the output (CHIP's
// NotifyDelegateFanDriveState); an unchanged setting drives nothing.
func (s *Server) change(set Setting) {
	if set == s.Setting() {
		return
	}
	s.apply(set)
	s.out.Send(set)
}

// follow sets the currents to a setting the fan took, unless a newer setting or a Report
// replaced it meanwhile; in Auto they wait for ReportCurrent.
func (s *Server) follow(set Setting) {
	if p, ok := set.Percent.Get(); ok && set == s.Setting() {
		s.setCurrent(p, set.Speed)
	}
}

func (s *Server) setCurrent(p uint8, sp dm.Nullable[uint8]) {
	if s.percentCurrent != p {
		s.percentCurrent = p
		s.Notify(uint32(fc.AttributePercentCurrent), false)
	}
	if v, ok := sp.Get(); ok && s.multiSpeed() && s.speedCurrent != v {
		s.speedCurrent = v
		s.Notify(uint32(fc.AttributeSpeedCurrent), false)
	}
}

// SetFanMode changes FanMode as a write does: CONSTRAINT_ERROR for an unknown mode or one
// FanModeSequence does not offer (4.4.6.1; CHIP answers INVALID_IN_STATE, see CONFORMANCE.md).
func (s *Server) SetFanMode(m fc.FanModeEnum) error {
	m = s.normalize(m)
	if !s.allowed(m) {
		return im.ConstraintError
	}
	if m != s.mode {
		s.change(s.modeSetting(m))
	}
	return nil
}

// SetPercentSetting changes PercentSetting as a write does; null is accepted in Auto only.
func (s *Server) SetPercentSetting(v dm.Nullable[uint8]) error {
	p, ok := v.Get()
	switch {
	case !ok && s.mode != fc.FanModeAuto:
		return im.InvalidInState
	case !ok:
		return nil
	case p > 100:
		return im.ConstraintError
	}
	if v != s.percent {
		s.change(s.percentSetting(p))
	}
	return nil
}

// SetSpeedSetting changes SpeedSetting as a write does; null is accepted in Auto only.
func (s *Server) SetSpeedSetting(v dm.Nullable[uint8]) error {
	if !s.multiSpeed() {
		return im.UnsupportedAttribute
	}
	sp, ok := v.Get()
	switch {
	case !ok && s.mode != fc.FanModeAuto:
		return im.InvalidInState
	case !ok:
		return nil
	case sp > s.cfg.SpeedMax:
		return im.ConstraintError
	}
	if v != s.speed {
		s.change(s.speedSetting(sp))
	}
	return nil
}

// Report sets the setting the fan runs at as seen at the device (a wall knob): PercentSetting
// with its FanMode and SpeedSetting, and the currents; the output is not called. Safe from
// any goroutine.
func (s *Server) Report(percent uint8) error {
	if percent > 100 {
		return fmt.Errorf("fancontrol: percent %d over 100", percent)
	}
	return s.Env.Run(func() {
		set := s.percentSetting(percent)
		s.out.Confirm(set)
		s.apply(set)
		s.follow(set)
	})
}

// ReportMode sets the mode seen at the device, with the setting a FanMode write leads to
// (Auto: PercentSetting and SpeedSetting null, the currents stay for ReportCurrent); the
// output is not called. A mode FanModeSequence lacks is an error. Safe from any goroutine.
func (s *Server) ReportMode(m fc.FanModeEnum) error {
	if m = s.normalize(m); !s.allowed(m) {
		return fmt.Errorf("fancontrol: mode %d not in sequence %d", m, s.cfg.Sequence)
	}
	return s.Env.Run(func() {
		set := s.modeSetting(m)
		s.out.Confirm(set)
		s.apply(set)
		s.follow(set)
	})
}

// ReportCurrent sets PercentCurrent (and SpeedCurrent, rounded up) to what the fan runs at,
// e.g. while it ramps or in Auto; the settings stay. Safe from any goroutine.
func (s *Server) ReportCurrent(percent uint8) error {
	if percent > 100 {
		return fmt.Errorf("fancontrol: percent %d over 100", percent)
	}
	return s.Env.Run(func() {
		s.setCurrent(percent, dm.NonNull(uint8((uint16(s.cfg.SpeedMax)*uint16(percent)+99)/100)))
	})
}

// Stop flushes pending writes; the endpoint is going away.
func (s *Server) Stop() { s.Flush() }

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) serves(attr uint32) bool {
	return slices.ContainsFunc(s.info.Attributes, func(a im.AttributeInfo) bool { return a.ID == attr })
}

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	if !s.serves(attr) {
		return im.UnsupportedAttribute
	}
	switch fc.AttributeID(attr) {
	case fc.AttributeFanMode:
		w.Uint(t, uint64(s.mode))
	case fc.AttributeFanModeSequence:
		w.Uint(t, uint64(s.cfg.Sequence))
	case fc.AttributePercentSetting:
		endpoint.PutNullable8(w, t, s.percent)
	case fc.AttributePercentCurrent:
		w.Uint(t, uint64(s.percentCurrent))
	case fc.AttributeSpeedMax:
		w.Uint(t, uint64(s.cfg.SpeedMax))
	case fc.AttributeSpeedSetting:
		endpoint.PutNullable8(w, t, s.speed)
	case fc.AttributeSpeedCurrent:
		w.Uint(t, uint64(s.speedCurrent))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

// Write is answered at once: the IM cannot hold a write response (CONFORMANCE.md); a
// failed output reverts the attributes.
func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if !s.serves(attr) {
		return im.UnsupportedAttribute
	}
	switch fc.AttributeID(attr) {
	case fc.AttributeFanMode:
		v, err := endpoint.DecodeUint(r, 0xFF)
		if err != nil {
			return err
		}
		return s.SetFanMode(fc.FanModeEnum(v))
	case fc.AttributePercentSetting, fc.AttributeSpeedSetting:
		v, err := endpoint.DecodeNullableUint(r, 0xFE)
		if err != nil {
			return err
		}
		n := dm.Null[uint8]()
		if x, ok := v.Get(); ok {
			n = dm.NonNull(uint8(x))
		}
		if fc.AttributeID(attr) == fc.AttributePercentSetting {
			return s.SetPercentSetting(n)
		}
		return s.SetSpeedSetting(n)
	}
	return im.UnsupportedWrite
}

// Invoke answers after the output took the new setting (endpoint.Env.Command).
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	if !s.cfg.Step || fc.CommandID(cmd) != fc.CommandStep {
		return im.Response{}, im.UnsupportedCommand
	}
	var req fc.StepRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	if req.Direction > fc.StepDirectionDecrease {
		return im.Response{}, im.ConstraintError
	}
	return s.Env.Command(ctx, func() (im.Response, error) {
		s.step(req.Direction, req.Wrap.Or(false), req.LowestOff.Or(true))
		return im.Response{}, nil
	})
}

// speedModes are the modes Step walks without MultiSpeed, slowest first.
func (s *Server) speedModes() []fc.FanModeEnum {
	var out []fc.FanModeEnum
	for _, m := range []fc.FanModeEnum{fc.FanModeLow, fc.FanModeMedium, fc.FanModeHigh} {
		if s.allowed(m) {
			out = append(out, m)
		}
	}
	return out
}

// step moves SpeedSetting by one (as connectedhomeip fan-stub.cpp HandleStep), or without
// MultiSpeed FanMode to the next speed mode of the sequence (the example of 4.4.7.1).
// Position 0 is Off; Auto (no setting) steps from below the lowest speed.
func (s *Server) step(dir fc.StepDirectionEnum, wrap, lowestOff bool) {
	modes := s.speedModes()
	top := s.cfg.SpeedMax
	cur, ok := s.speed.Get()
	if !s.multiSpeed() {
		top, cur, ok = uint8(len(modes)), 0, s.mode != fc.FanModeAuto
		for i, m := range modes {
			if m == s.mode {
				cur = uint8(i + 1)
			}
		}
	}
	lowest := uint8(1)
	if lowestOff {
		lowest = 0
	}
	next := cur
	switch {
	case dir == fc.StepDirectionIncrease && !ok:
		next = 1
	case dir == fc.StepDirectionIncrease && cur < top:
		next = cur + 1
	case dir == fc.StepDirectionIncrease && wrap:
		next = lowest
	case dir == fc.StepDirectionDecrease && !ok:
		next = lowest
	case dir == fc.StepDirectionDecrease && cur > lowest:
		next = cur - 1
	case dir == fc.StepDirectionDecrease && wrap:
		next = top
	case dir == fc.StepDirectionDecrease && cur == 0:
		next = lowest
	}
	switch {
	case ok && next == cur:
	case s.multiSpeed():
		s.change(s.speedSetting(next))
	case next == 0:
		s.change(s.modeSetting(fc.FanModeOff))
	default:
		s.change(s.modeSetting(modes[next-1]))
	}
}

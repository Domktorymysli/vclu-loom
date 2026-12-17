// Package levelcontrol is the Level Control cluster server (Application Cluster
// Specification 1.6.1, 1.6) with the OnOff and Lighting features: MoveToLevel, Move,
// Step, Stop and their WithOnOff variants with transitions on the injected clock,
// OnLevel and the On/Off coupling, StartUpCurrentLevel, Options/OptionsMask,
// MinLevel/MaxLevel, RemainingTime and the quieter reporting of CurrentLevel.
// Behaviour follows connectedhomeip LevelControlCluster.cpp (commit 3e201930);
// matter.js counterpart: behaviors/level-control. CONFORMANCE.md lists the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop
// unless their comment says otherwise.
package levelcontrol

import (
	"slices"
	"time"

	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Level bounds (1.6.6.1, 1.6.6.3; MinLevel is 1 with the Lighting feature).
const (
	MaxLevel         = 254
	LightingMinLevel = 1
)

// OnOff is the On/Off server on the same endpoint (behaviors/onoff.Server).
type OnOff interface {
	OnOff() bool
	SetOnOffWithTimeReset(on bool)
	OnChange(func(on bool))
}

// Config configures the server. Optional attributes are present when set.
type Config struct {
	Lighting bool  // LT: MinLevel 1, MaxLevel 254, StartUpCurrentLevel, RemainingTime
	OnOff    OnOff // the On/Off server of the endpoint; nil: none
	// OnOffFeature sets the OO feature: On/Off changes fade the level (needs OnOff).
	OnOffFeature bool

	MinLevel, MaxLevel  dm.Optional[uint8] // fixed by Lighting
	DefaultMoveRate     dm.Optional[dm.Nullable[uint8]]
	OnTransitionTime    dm.Optional[dm.Nullable[uint16]]
	OffTransitionTime   dm.Optional[dm.Nullable[uint16]]
	OnOffTransitionTime dm.Optional[uint16]

	// Defaults used when nothing is stored.
	InitialLevel        dm.Nullable[uint8]
	StartUpCurrentLevel dm.Nullable[uint8]
	// Output gets every new CurrentLevel, also the one at start (not on a bridged Env), outside
	// the loop (the dimmer driver).
	Output func(level uint8) error
}

// internalOff marks the fade to MinLevel started by an Off (CHIP kInternalOffTransition).
const internalOff = 0xFFFFFFFF

// Server is the Level Control cluster server.
type Server struct {
	endpoint.Base
	cfg  Config
	info im.ClusterInfo
	out  *endpoint.Outlet[uint8]

	current             dm.Nullable[uint8]
	options             lc.OptionsBitmap
	onLevel             dm.Nullable[uint8]
	min, max            uint8
	defaultMoveRate     dm.Nullable[uint8]
	startUp             dm.Nullable[uint8]
	onTransitionTime    dm.Nullable[uint16]
	offTransitionTime   dm.Nullable[uint16]
	onOffTransitionTime uint16
	remaining           uint16 // RemainingTime, 1/10 s

	lastLevelReport     time.Time
	lastRemainingReport uint16
	levelBeforeOff      dm.Nullable[uint8]
	ignoreOnOff         bool
	tr                  transition
	sent                dm.Optional[uint8] // the last level handed to the output
	coupled             []func(level uint8)
}

type transition struct {
	timer   *endpoint.Timer
	cmd     uint32
	initial uint8
	target  uint8
	total   time.Duration
	start   time.Time
}

// next is the time from elapsed to the next level: level k of n is due at total*k/n,
// rounded up, so the last one lands on total.
func (t *transition) next(elapsed time.Duration) time.Duration {
	n := int64(t.target) - int64(t.initial)
	if n < 0 {
		n = -n
	}
	k := int64(elapsed)*n/int64(t.total) + 1
	return time.Duration((int64(t.total)*k+n-1)/n) - elapsed
}

// New loads CurrentLevel and StartUpCurrentLevel from storage and links the On/Off server;
// on a bridged Env (endpoint.Env.Bridged) neither StartUpCurrentLevel nor the output is applied.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, lc.ID), cfg: cfg, current: cfg.InitialLevel, max: MaxLevel,
		startUp: cfg.StartUpCurrentLevel, onOffTransitionTime: cfg.OnOffTransitionTime.Or(0)}
	if cfg.OnOff == nil {
		s.cfg.OnOffFeature = false
	}
	if cfg.Lighting {
		s.cfg.MinLevel, s.cfg.MaxLevel = dm.Some[uint8](LightingMinLevel), dm.Some[uint8](MaxLevel)
	}
	s.min, s.max = s.cfg.MinLevel.Or(0), s.cfg.MaxLevel.Or(MaxLevel)
	s.defaultMoveRate = cfg.DefaultMoveRate.Or(dm.Null[uint8]())
	s.onTransitionTime = cfg.OnTransitionTime.Or(dm.Null[uint16]())
	s.offTransitionTime = cfg.OffTransitionTime.Or(dm.Null[uint16]())
	s.out = endpoint.NewOutlet(env, "level output", cfg.Output)
	s.out.OnRevert(s.revertTo)
	s.info = im.ClusterInfo{ID: lc.ID, Revision: lc.Revision}
	if s.cfg.OnOffFeature {
		s.info.FeatureMap |= uint32(lc.FeatureOnOff)
	}
	if cfg.Lighting {
		s.info.FeatureMap |= uint32(lc.FeatureLighting)
	}
	present := map[lc.AttributeID]bool{lc.AttributeCurrentLevel: true, lc.AttributeOptions: true, lc.AttributeOnLevel: true,
		lc.AttributeMinLevel: s.cfg.MinLevel.Present(), lc.AttributeMaxLevel: s.cfg.MaxLevel.Present(),
		lc.AttributeDefaultMoveRate: cfg.DefaultMoveRate.Present(), lc.AttributeOnTransitionTime: cfg.OnTransitionTime.Present(),
		lc.AttributeOffTransitionTime: cfg.OffTransitionTime.Present(), lc.AttributeOnOffTransitionTime: cfg.OnOffTransitionTime.Present(),
		lc.AttributeStartUpCurrentLevel: cfg.Lighting, lc.AttributeRemainingTime: cfg.Lighting}
	for _, a := range lc.Attributes {
		if present[a.ID] && !slices.ContainsFunc(s.info.Attributes, func(x im.AttributeInfo) bool { return x.ID == uint32(a.ID) }) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	// The *WithOnOff commands are mandatory even without the OO feature (CHIP, spec issue 12613).
	for _, c := range lc.Commands {
		if c.ID <= lc.CommandStopWithOnOff {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	s.start()
	return s
}

func (s *Server) start() {
	cur := s.current
	if v, ok := s.Load8(uint32(lc.AttributeCurrentLevel)); ok {
		cur = v
	}
	if s.cfg.Lighting {
		if v, ok := s.Load8(uint32(lc.AttributeStartUpCurrentLevel)); ok {
			s.startUp = v
		}
		if !s.startUp.IsNull() && !s.Env.Bridged {
			cur = s.startUp
		}
	}
	if v, ok := cur.Get(); ok {
		cur = dm.NonNull(min(max(v, s.min), s.max))
	}
	s.current = cur
	s.lastLevelReport = s.Env.Clock.Now()
	if v, ok := cur.Get(); ok {
		s.out.Confirm(v)
		if !s.Env.Bridged {
			s.out.Send(v)
		}
	}
	if s.cfg.OnOffFeature {
		s.cfg.OnOff.OnChange(s.onOffChanged)
	}
}

// CurrentLevel returns the CurrentLevel attribute.
func (s *Server) CurrentLevel() dm.Nullable[uint8] { return s.current }

// MinLevel and MaxLevel return the level bounds in use.
func (s *Server) MinLevel() uint8 { return s.min }
func (s *Server) MaxLevel() uint8 { return s.max }

// RemainingTime returns the RemainingTime attribute (1/10 s).
func (s *Server) RemainingTime() uint16 { return s.remaining }

// Options returns the Options attribute.
func (s *Server) Options() lc.OptionsBitmap { return s.options }

// SetOptions sets the Options attribute.
func (s *Server) SetOptions(o lc.OptionsBitmap) {
	if s.options != o {
		s.options = o
		s.Notify(uint32(lc.AttributeOptions), false)
	}
}

// TransitionActive reports whether a transition is running.
func (s *Server) TransitionActive() bool { return s.tr.timer.Active() }

// Report sets CurrentLevel to what the application observed; safe from any goroutine.
// The output is not told and a running transition stops.
func (s *Server) Report(level uint8) error {
	return s.Env.Run(func() { s.report(level) })
}

func (s *Server) report(level uint8) {
	level = min(max(level, s.min), s.max)
	s.out.Confirm(level)
	if s.echo(level) {
		return
	}
	s.sent = dm.Optional[uint8]{} // a real change: a later report of the sent level is real too
	s.stopTransition()
	s.current = dm.NonNull(level)
	s.reportLevel(true)
	s.SaveLogged(uint32(lc.AttributeCurrentLevel), endpoint.Stored8(s.current))
}

// revertTo puts CurrentLevel back to the last level the output took, after it
// failed; a running transition stops.
func (s *Server) revertTo(level uint8) {
	s.sent = dm.Optional[uint8]{}
	s.stopTransition()
	if v, ok := s.current.Get(); ok && v == level {
		return
	}
	s.current = dm.NonNull(level)
	s.reportLevel(true)
	s.SaveLogged(uint32(lc.AttributeCurrentLevel), endpoint.Stored8(s.current))
}

// echo reports whether a level is the current one or one already sent to the
// application: the last sent, or during a transition one on the way from its start.
func (s *Server) echo(level uint8) bool {
	cur, ok := s.current.Get()
	switch {
	case ok && cur == level, s.sent.Present() && s.sent.Or(0) == level:
		return true
	case ok && s.tr.timer.Active():
		lo, hi := min(s.tr.initial, cur), max(s.tr.initial, cur)
		return level >= lo && level <= hi
	}
	return false
}

// Stop ends a transition and writes pending values; the endpoint is going away.
func (s *Server) Stop() {
	s.tr.timer.Stop()
	s.Flush()
}

func withOnOff(cmd uint32) bool {
	switch lc.CommandID(cmd) {
	case lc.CommandMoveToLevelWithOnOff, lc.CommandMoveWithOnOff, lc.CommandStepWithOnOff, lc.CommandStopWithOnOff:
		return cmd != internalOff
	}
	return false
}

func (s *Server) onOff() bool { return s.cfg.OnOff != nil && s.cfg.OnOff.OnOff() }

// setOnOff changes the On/Off server, which must not fade the level back (CHIP SetOnOff).
func (s *Server) setOnOff(on bool) {
	if s.cfg.OnOff == nil || on == s.onOff() {
		return
	}
	s.ignoreOnOff = true
	s.cfg.OnOff.SetOnOffWithTimeReset(on)
	s.ignoreOnOff = false
}

// executeIfOff is the Options processing of 1.6.6.9: commands run while off only with ExecuteIfOff.
func (s *Server) executeIfOff(mask, override lc.OptionsBitmap) bool {
	if s.cfg.OnOff == nil || s.onOff() {
		return true
	}
	if mask&lc.OptionsExecuteIfOff != 0 {
		return override&lc.OptionsExecuteIfOff != 0
	}
	return s.options&lc.OptionsExecuteIfOff != 0
}

func (s *Server) validLevel(v uint8) bool {
	return v <= MaxLevel && (!s.cfg.MinLevel.Present() || v >= s.min) && (!s.cfg.MaxLevel.Present() || v <= s.max)
}

// setLevel sets CurrentLevel; a quiet change is reported at most once per second (1.6.6.2).
// A transition step (force false) is persisted within endpoint.SaveDelay, a settled level at once.
func (s *Server) setLevel(level uint8, force bool) error {
	if !s.validLevel(level) {
		return im.ConstraintError
	}
	if v, ok := s.current.Get(); ok && v == level {
		return nil
	}
	wasNull := s.current.IsNull()
	s.current = dm.NonNull(level)
	s.reportLevel(force || wasNull)
	if force {
		s.SaveLogged(uint32(lc.AttributeCurrentLevel), endpoint.Stored8(s.current))
	} else {
		s.SaveLater(uint32(lc.AttributeCurrentLevel), endpoint.Stored8(s.current))
	}
	s.sent = dm.Some(level)
	s.out.Send(level)
	if s.options&lc.OptionsCoupleColorTempToLevel != 0 {
		for _, f := range s.coupled {
			f(level)
		}
	}
	return nil
}

// OnCoupledLevel adds a listener told about the CurrentLevel changes the cluster makes
// while Options has CoupleColorTempToLevel (1.6.6.9): Color Control follows them with
// its color temperature (CHIP updateCoupledColorTemp).
func (s *Server) OnCoupledLevel(f func(level uint8)) { s.coupled = append(s.coupled, f) }

func (s *Server) reportLevel(force bool) {
	now := s.Env.Clock.Now()
	if force || now.Sub(s.lastLevelReport) >= time.Second {
		s.lastLevelReport = now
		s.Notify(uint32(lc.AttributeCurrentLevel), false)
		return
	}
	s.Notify(uint32(lc.AttributeCurrentLevel), true)
}

// updateRemaining sets RemainingTime (Lighting) with its reporting rules (1.6.6.2):
// from a command when it changes by more than 10, and whenever it becomes 0.
func (s *Server) updateRemaining(d time.Duration, fromCommand bool) {
	if !s.cfg.Lighting {
		return
	}
	ds := uint16((d + 99*time.Millisecond) / (100 * time.Millisecond))
	if ds == s.remaining {
		return
	}
	s.remaining = ds
	last := s.lastRemainingReport
	report := ds == 0 && last != 0
	if fromCommand && !report && s.tr.total >= time.Second {
		report = ds > last && ds-last > 10 || last > ds && last-ds > 10
	}
	if report {
		s.lastRemainingReport = ds
	}
	s.Notify(uint32(lc.AttributeRemainingTime), !report)
}

// stopTransition ends a running transition; where it stopped is persisted.
func (s *Server) stopTransition() {
	if s.tr.timer.Active() {
		s.tr.timer.Stop()
		s.Flush()
	}
	s.updateRemaining(0, true)
}

func (s *Server) startTransition(cmd uint32, initial, target uint8, total time.Duration) {
	s.tr = transition{cmd: cmd, initial: initial, target: target, total: total, start: s.Env.Clock.Now()}
	s.updateRemaining(total, true)
	s.tr.timer = s.Env.AfterFunc(s.tr.next(0), s.step)
}

func (s *Server) step() {
	if s.current.IsNull() {
		return
	}
	t := &s.tr
	elapsed := s.Env.Clock.Now().Sub(t.start)
	var rem time.Duration
	if t.total > 0 && elapsed < t.total {
		rem = t.total - elapsed
	}
	s.updateRemaining(rem, false)
	level := t.target
	if elapsed < t.total {
		level = uint8(int(t.initial) + int(int64(int(t.target)-int(t.initial))*int64(elapsed)/int64(t.total)))
	}
	if level != t.target && elapsed < t.total {
		_ = s.setLevel(level, false)
		t.timer = s.Env.AfterFunc(t.next(elapsed), s.step)
		return
	}
	_ = s.setLevel(t.target, true)
	s.updateRemaining(0, true)
	if (withOnOff(t.cmd) || t.cmd == internalOff) && (t.target == s.min || t.target == 0) {
		s.setOnOff(false)
	}
	s.restoreAfterOff(t.cmd, t.target)
}

// restoreAfterOff: after the fade of an Off, with OnLevel null the level before the Off returns.
func (s *Server) restoreAfterOff(cmd uint32, target uint8) {
	if cmd == internalOff && target == s.min && s.onLevel.IsNull() {
		if v, ok := s.levelBeforeOff.Get(); ok {
			_ = s.setLevel(v, true)
		}
	}
}

// moveToLevel: tt is the transition time; null uses OnOffTransitionTime.
func (s *Server) moveToLevel(cmd uint32, level uint8, tt dm.Nullable[time.Duration], mask, override lc.OptionsBitmap) error {
	if level > MaxLevel {
		return im.ConstraintError
	}
	level = min(max(level, s.min), s.max) // 1.6.7.1: clipped to MinLevel..MaxLevel
	if withOnOff(cmd) {
		s.setOnOff(true)
	} else if !s.executeIfOff(mask, override) {
		return nil
	}
	s.stopTransition()
	cur, ok := s.current.Get()
	if !ok {
		if err := s.setLevel(level, true); err != nil {
			return err
		}
		if withOnOff(cmd) && level == s.min {
			s.setOnOff(false)
		}
		return nil
	}
	total := or(tt, tenths(s.onOffTransitionTime))
	steps := int(level) - int(cur)
	if steps < 0 {
		steps = -steps
	}
	if steps > 0 && total/time.Duration(steps) > 0 {
		s.startTransition(cmd, cur, level, total)
		return nil
	}
	if err := s.setLevel(level, true); err != nil {
		return err
	}
	if (withOnOff(cmd) || cmd == internalOff) && level == s.min {
		s.setOnOff(false)
	}
	s.restoreAfterOff(cmd, level)
	return nil
}

func (s *Server) move(cmd uint32, mode lc.MoveModeEnum, rate dm.Nullable[uint8], mask, override lc.OptionsBitmap) error {
	if r, ok := rate.Get(); ok && r == 0 {
		return im.InvalidCommand
	}
	if mode > lc.MoveModeDown {
		return im.InvalidCommand
	}
	cur, ok := s.current.Get()
	if !ok {
		return im.Failure
	}
	if rate.IsNull() && s.cfg.DefaultMoveRate.Present() {
		rate = s.defaultMoveRate
	}
	up := mode == lc.MoveModeUp
	if withOnOff(cmd) && up {
		s.setOnOff(true)
	} else if !withOnOff(cmd) && !s.executeIfOff(mask, override) {
		return nil
	}
	s.stopTransition()
	target := uint8(0)
	if up {
		target = MaxLevel
		if s.cfg.MaxLevel.Present() {
			target = s.max
		}
	} else if s.cfg.MinLevel.Present() {
		target = s.min
	}
	diff := 0
	if up && cur < target {
		diff = int(target - cur)
	} else if !up && cur > target {
		diff = int(cur - target)
	}
	r, ok := rate.Get()
	if !ok || diff == 0 {
		if err := s.setLevel(target, true); err != nil {
			return err
		}
		if withOnOff(cmd) && target == s.min {
			s.setOnOff(false)
		}
		return nil
	}
	tickDur := max(time.Second/time.Duration(r)/time.Millisecond*time.Millisecond, time.Millisecond)
	s.startTransition(cmd, cur, target, time.Duration(diff)*tickDur)
	return nil
}

func (s *Server) stepCmd(cmd uint32, mode lc.StepModeEnum, size uint8, tt dm.Nullable[uint16], mask, override lc.OptionsBitmap) error {
	if size == 0 || mode > lc.StepModeDown {
		return im.InvalidCommand
	}
	cur, ok := s.current.Get()
	if !ok {
		return im.Failure
	}
	up := mode == lc.StepModeUp
	if withOnOff(cmd) && up {
		s.setOnOff(true)
	} else if !withOnOff(cmd) && !s.executeIfOff(mask, override) {
		return nil
	}
	s.stopTransition()
	var target uint8
	if up {
		top := MaxLevel
		if s.cfg.MaxLevel.Present() {
			top = int(s.max)
		}
		target = uint8(min(int(cur)+int(size), top))
	} else {
		bottom := 0
		if s.cfg.MinLevel.Present() {
			bottom = int(s.min)
		}
		target = uint8(max(int(cur)-int(size), bottom))
	}
	steps := int(target) - int(cur)
	if steps < 0 {
		steps = -steps
	}
	total := time.Duration(or(tt, 0)) * 100 * time.Millisecond
	if total == 0 || steps == 0 || total/time.Duration(steps) == 0 {
		if err := s.setLevel(target, true); err != nil {
			return err
		}
		if withOnOff(cmd) && target == s.min {
			s.setOnOff(false)
		}
		return nil
	}
	s.startTransition(cmd, cur, target, total)
	return nil
}

func (s *Server) stop(cmd uint32, mask, override lc.OptionsBitmap) error {
	if !withOnOff(cmd) && !s.executeIfOff(mask, override) {
		return nil
	}
	s.stopTransition()
	if v, ok := s.current.Get(); ok {
		return s.setLevel(v, true)
	}
	return nil
}

// onOffChanged is the effect of On/Off commands on the level (OO feature, 1.6.4.1.1).
func (s *Server) onOffChanged(on bool) {
	cur, ok := s.current.Get()
	if !ok || s.ignoreOnOff {
		return
	}
	all := lc.OptionsExecuteIfOff
	if on {
		stored := cur
		if s.tr.cmd == internalOff && s.tr.timer.Active() {
			stored = or(s.levelBeforeOff, stored) // an On during the Off fade restores the level before the Off
		}
		target := or(s.onLevel, stored)
		_ = s.setLevel(s.min, true)
		tt := dm.Null[uint16]()
		if s.cfg.OnTransitionTime.Present() && !s.onTransitionTime.IsNull() {
			tt = s.onTransitionTime
		} else if s.cfg.OnOffTransitionTime.Present() {
			tt = dm.NonNull(s.onOffTransitionTime)
		}
		_ = s.moveToLevel(uint32(lc.CommandMoveToLevel), target, dur(tt), all, all)
		return
	}
	s.levelBeforeOff = s.current
	tt := dm.Null[uint16]()
	if s.cfg.OffTransitionTime.Present() && !s.offTransitionTime.IsNull() {
		tt = s.offTransitionTime
	} else if s.cfg.OnOffTransitionTime.Present() {
		tt = dm.NonNull(s.onOffTransitionTime)
	}
	_ = s.moveToLevel(internalOff, s.min, dur(tt), all, all)
}

// MoveToLevel runs the MoveToLevel command from the application.
func (s *Server) MoveToLevel(level uint8, tt dm.Nullable[uint16], mask, override lc.OptionsBitmap) error {
	return s.moveToLevel(uint32(lc.CommandMoveToLevel), level, dur(tt), mask, override)
}

// MoveToLevelWithOnOff runs MoveToLevelWithOnOff from the application.
func (s *Server) MoveToLevelWithOnOff(level uint8, tt dm.Nullable[uint16], mask, override lc.OptionsBitmap) error {
	return s.moveToLevel(uint32(lc.CommandMoveToLevelWithOnOff), level, dur(tt), mask, override)
}

// StepWithOnOff runs StepWithOnOff from the application.
func (s *Server) StepWithOnOff(mode lc.StepModeEnum, size uint8, tt dm.Nullable[uint16], mask, override lc.OptionsBitmap) error {
	return s.stepCmd(uint32(lc.CommandStepWithOnOff), mode, size, tt, mask, override)
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) has(attr uint32) bool {
	return slices.ContainsFunc(s.info.Attributes, func(a im.AttributeInfo) bool { return a.ID == attr })
}

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	if !s.has(attr) {
		return im.UnsupportedAttribute
	}
	switch lc.AttributeID(attr) {
	case lc.AttributeCurrentLevel:
		endpoint.PutNullable8(w, t, s.current)
	case lc.AttributeRemainingTime:
		w.Uint(t, uint64(s.remaining))
	case lc.AttributeMinLevel:
		w.Uint(t, uint64(s.min))
	case lc.AttributeMaxLevel:
		w.Uint(t, uint64(s.max))
	case lc.AttributeOptions:
		w.Uint(t, uint64(s.options))
	case lc.AttributeOnOffTransitionTime:
		w.Uint(t, uint64(s.onOffTransitionTime))
	case lc.AttributeOnLevel:
		endpoint.PutNullable8(w, t, s.onLevel)
	case lc.AttributeOnTransitionTime:
		endpoint.PutNullable16(w, t, s.onTransitionTime)
	case lc.AttributeOffTransitionTime:
		endpoint.PutNullable16(w, t, s.offTransitionTime)
	case lc.AttributeDefaultMoveRate:
		endpoint.PutNullable8(w, t, s.defaultMoveRate)
	case lc.AttributeStartUpCurrentLevel:
		endpoint.PutNullable8(w, t, s.startUp)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func nullable8(v dm.Nullable[uint64]) dm.Nullable[uint8] {
	if x, ok := v.Get(); ok {
		return dm.NonNull(uint8(x))
	}
	return dm.Null[uint8]()
}

func nullable16(v dm.Nullable[uint64]) dm.Nullable[uint16] {
	if x, ok := v.Get(); ok {
		return dm.NonNull(uint16(x))
	}
	return dm.Null[uint16]()
}

func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if !s.has(attr) {
		return im.UnsupportedAttribute
	}
	switch lc.AttributeID(attr) {
	case lc.AttributeOptions:
		v, err := endpoint.DecodeUint(r, 0xFF)
		if err != nil {
			return err
		}
		s.SetOptions(lc.OptionsBitmap(v))
	case lc.AttributeOnLevel:
		v, err := endpoint.DecodeNullableUint(r, 0xFE)
		if err != nil {
			return err
		}
		n := nullable8(v)
		if x, ok := n.Get(); ok && !s.validLevel(x) {
			return im.ConstraintError
		}
		if n != s.onLevel {
			s.onLevel = n
			s.Notify(attr, false)
		}
	case lc.AttributeDefaultMoveRate:
		v, err := endpoint.DecodeNullableUint(r, 0xFE)
		if err != nil {
			return err
		}
		if or(v, 1) < 1 {
			return im.ConstraintError
		}
		if n := nullable8(v); n != s.defaultMoveRate {
			s.defaultMoveRate = n
			s.Notify(attr, false)
		}
	case lc.AttributeStartUpCurrentLevel:
		v, err := endpoint.DecodeNullableUint(r, 0xFE)
		if err != nil {
			return err
		}
		return s.SetStartUpCurrentLevel(nullable8(v))
	case lc.AttributeOnTransitionTime, lc.AttributeOffTransitionTime:
		v, err := endpoint.DecodeNullableUint(r, 0xFFFE)
		if err != nil {
			return err
		}
		p := &s.onTransitionTime
		if lc.AttributeID(attr) == lc.AttributeOffTransitionTime {
			p = &s.offTransitionTime
		}
		if n := nullable16(v); n != *p {
			*p = n
			s.Notify(attr, false)
		}
	case lc.AttributeOnOffTransitionTime:
		v, err := endpoint.DecodeUint(r, 0xFFFF)
		if err != nil {
			return err
		}
		if uint16(v) != s.onOffTransitionTime {
			s.onOffTransitionTime = uint16(v)
			s.Notify(attr, false)
		}
	default:
		return im.UnsupportedWrite
	}
	return nil
}

// SetStartUpCurrentLevel sets and persists StartUpCurrentLevel.
func (s *Server) SetStartUpCurrentLevel(v dm.Nullable[uint8]) error {
	if v == s.startUp {
		return nil
	}
	if err := s.Save(uint32(lc.AttributeStartUpCurrentLevel), endpoint.Stored8(v)); err != nil {
		return err
	}
	s.startUp = v
	s.Notify(uint32(lc.AttributeStartUpCurrentLevel), false)
	return nil
}

// Invoke answers after the outputs took the values the command set at once; a
// transition is answered at its start, its steps are not waited for.
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	return s.Env.Command(ctx, func() (im.Response, error) { return s.invoke(cmd, r) })
}

func (s *Server) invoke(cmd uint32, r *tlv.Reader) (im.Response, error) {
	var err error
	switch c := lc.CommandID(cmd); c {
	case lc.CommandMoveToLevel, lc.CommandMoveToLevelWithOnOff:
		var q lc.MoveToLevelRequest
		if err = im.DecodeFields(r, &q); err == nil {
			err = s.moveToLevel(cmd, q.Level, dur(q.TransitionTime), q.OptionsMask, q.OptionsOverride)
		}
	case lc.CommandMove, lc.CommandMoveWithOnOff:
		var q lc.MoveRequest
		if err = im.DecodeFields(r, &q); err == nil {
			err = s.move(cmd, q.MoveMode, q.Rate, q.OptionsMask, q.OptionsOverride)
		}
	case lc.CommandStep, lc.CommandStepWithOnOff:
		var q lc.StepRequest
		if err = im.DecodeFields(r, &q); err == nil {
			err = s.stepCmd(cmd, q.StepMode, q.StepSize, q.TransitionTime, q.OptionsMask, q.OptionsOverride)
		}
	case lc.CommandStop, lc.CommandStopWithOnOff:
		var q lc.StopRequest
		if err = im.DecodeFields(r, &q); err == nil {
			err = s.stop(cmd, q.OptionsMask, q.OptionsOverride)
		}
	default:
		err = im.UnsupportedCommand
	}
	return im.Response{}, err
}

// SceneSave returns the scene extension field values (CurrentLevel when known).
func (s *Server) SceneSave() []sm.AttributeValuePairStruct {
	v, ok := s.current.Get()
	if !ok {
		return nil
	}
	return []sm.AttributeValuePairStruct{{AttributeID: dm.AttributeID(lc.AttributeCurrentLevel), ValueUnsigned8: dm.Some(v)}}
}

// SceneValidate checks pairs of an AddScene: only CurrentLevel is a scene attribute here.
func (s *Server) SceneValidate(pairs []sm.AttributeValuePairStruct) error {
	for _, p := range pairs {
		if p.AttributeID != dm.AttributeID(lc.AttributeCurrentLevel) {
			return im.UnsupportedAttribute
		}
		if _, err := endpoint.SceneU8(p, MaxLevel); err != nil {
			return err
		}
	}
	return nil
}

// SceneApply recalls CurrentLevel over d, also while off.
func (s *Server) SceneApply(pairs []sm.AttributeValuePairStruct, d time.Duration) error {
	for _, p := range pairs {
		if v, ok := p.ValueUnsigned8.Get(); ok && p.AttributeID == dm.AttributeID(lc.AttributeCurrentLevel) {
			all := lc.OptionsExecuteIfOff
			_ = s.moveToLevel(uint32(lc.CommandMoveToLevel), v, dm.NonNull(d), all, all)
		}
	}
	return nil
}

func or[T any](n dm.Nullable[T], def T) T {
	if v, ok := n.Get(); ok {
		return v
	}
	return def
}

// tenths is a time in tenths of a second.
func tenths(v uint16) time.Duration { return time.Duration(v) * 100 * time.Millisecond }

func dur(tt dm.Nullable[uint16]) dm.Nullable[time.Duration] {
	if v, ok := tt.Get(); ok {
		return dm.NonNull(tenths(v))
	}
	return dm.Null[time.Duration]()
}

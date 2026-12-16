// Package onoff is the On/Off cluster server (Application Cluster Specification
// 1.6.1, 1.5) with the Lighting and OffOnly features: OnOff persisted, StartUpOnOff,
// GlobalSceneControl, OnTime/OffWaitTime countdowns, OffWithEffect,
// OnWithRecallGlobalScene, OnWithTimedOff. Behaviour follows connectedhomeip
// OnOffCluster.cpp and OnOffLightingCluster.cpp (commit 3e201930); matter.js
// counterpart: behaviors/on-off. CONFORMANCE.md lists the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop
// unless their comment says otherwise.
package onoff

import (
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// tick is the OnTime/OffWaitTime unit (1/10 s); reportDelta is CHIP's kValueDeltaReportTrigger.
const (
	tick        = 100 * time.Millisecond
	reportDelta = 10
)

// GlobalScenes stores and recalls the global scene (Scenes Management, group 0 scene 0).
type GlobalScenes interface {
	StoreGlobalScene(fabric uint8) error
	RecallGlobalScene(fabric uint8) error
}

// Config configures the server.
type Config struct {
	Lighting bool // LT feature (On/Off Light and Dimmable Light need it)
	OffOnly  bool // OFFONLY feature; excludes Lighting
	// Defaults used when nothing is stored.
	OnOff        bool
	StartUpOnOff dm.Nullable[onoff.StartUpOnOffEnum]
	// OTA marks a start after a software update: StartUpOnOff is not applied (as CHIP's StartupType kOTA).
	OTA bool
	// Output gets every new OnOff value, also the one at start (not on a bridged Env), outside
	// the loop (the lamp driver).
	Output func(on bool) error
	// Effect plays an OffWithEffect animation; it runs on the loop and must return at once. nil plays none.
	Effect func(id onoff.EffectIdentifierEnum, variant uint8) error
	Scenes GlobalScenes // nil: OnWithRecallGlobalScene just turns on
}

// Server is the On/Off cluster server.
type Server struct {
	endpoint.Base
	cfg  Config
	info im.ClusterInfo
	out  *endpoint.Outlet[bool]

	on           bool
	globalScene  bool
	onTime       uint16
	offWaitTime  uint16
	startUpOnOff dm.Nullable[onoff.StartUpOnOffEnum]
	timer        *endpoint.Timer // OnTime/OffWaitTime countdown
	tickAt       time.Time       // deadline of the countdown's next tick
	sceneTimer   *endpoint.Timer
	sceneTarget  bool
	listeners    []func(on bool)
}

// New loads OnOff and StartUpOnOff from storage and applies StartUpOnOff (Lighting);
// on a bridged Env (endpoint.Env.Bridged) neither StartUpOnOff nor the output is applied.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, onoff.ID), cfg: cfg, on: cfg.OnOff, globalScene: true, startUpOnOff: cfg.StartUpOnOff}
	s.out = endpoint.NewOutlet(env, "on/off output", cfg.Output)
	s.out.OnRevert(s.setReported) // the output failed: back to the last confirmed value
	s.info = im.ClusterInfo{ID: onoff.ID, Revision: onoff.Revision}
	switch {
	case cfg.OffOnly:
		s.info.FeatureMap = uint32(onoff.FeatureOffOnly)
	case cfg.Lighting:
		s.info.FeatureMap = uint32(onoff.FeatureLighting)
	}
	for _, a := range onoff.Attributes {
		if a.ID == onoff.AttributeOnOff || cfg.Lighting && !cfg.OffOnly {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, c := range onoff.Commands {
		switch {
		case c.ID == onoff.CommandOff,
			!cfg.OffOnly && (c.ID == onoff.CommandOn || c.ID == onoff.CommandToggle),
			s.lighting() && c.ID >= onoff.CommandOffWithEffect:
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	s.start()
	return s
}

func (s *Server) lighting() bool { return s.cfg.Lighting && !s.cfg.OffOnly }

func (s *Server) start() {
	if v, ok := s.Load(uint32(onoff.AttributeOnOff)); ok && len(v) == 1 {
		s.on = v[0] != 0
	}
	if s.lighting() {
		if v, ok := s.Load8(uint32(onoff.AttributeStartUpOnOff)); ok {
			s.startUpOnOff = dm.Nullable[onoff.StartUpOnOffEnum]{}
			if x, set := v.Get(); set && x <= uint8(onoff.StartUpOnOffToggle) { // 3-254 are not values: null
				s.startUpOnOff = dm.NonNull(onoff.StartUpOnOffEnum(x))
			}
		}
		if x, set := s.startUpOnOff.Get(); set && !s.cfg.OTA && !s.Env.Bridged {
			target := s.on
			switch x {
			case onoff.StartUpOnOffOff:
				target = false
			case onoff.StartUpOnOffOn:
				target = true
			case onoff.StartUpOnOffToggle:
				target = !target
			}
			if target != s.on {
				s.on = target
				s.persist()
			}
		}
	}
	s.out.Confirm(s.on)
	if !s.Env.Bridged {
		s.out.Send(s.on)
	}
}

func (s *Server) persist() {
	b := byte(0)
	if s.on {
		b = 1
	}
	s.SaveLogged(uint32(onoff.AttributeOnOff), []byte{b})
}

// OnOff returns the OnOff attribute.
func (s *Server) OnOff() bool { return s.on }

// OnTime returns the OnTime attribute.
func (s *Server) OnTime() uint16 { return s.onTime }

// OffWaitTime returns the OffWaitTime attribute.
func (s *Server) OffWaitTime() uint16 { return s.offWaitTime }

// StartUpOnOff returns the StartUpOnOff attribute.
func (s *Server) StartUpOnOff() dm.Nullable[onoff.StartUpOnOffEnum] { return s.startUpOnOff }

// GlobalSceneControl returns the GlobalSceneControl attribute.
func (s *Server) GlobalSceneControl() bool { return s.globalScene }

// OnChange adds a listener told about every OnOff change made by the cluster (not by Report).
func (s *Server) OnChange(f func(on bool)) { s.listeners = append(s.listeners, f) }

// SetOnOff changes OnOff, persists it, tells the listeners and the output (CHIP OnOffCluster::SetOnOff).
func (s *Server) SetOnOff(on bool) {
	s.sceneTimer.Stop()
	if s.on == on {
		return
	}
	s.on = on
	s.Notify(uint32(onoff.AttributeOnOff), false)
	s.persist()
	for _, f := range s.listeners {
		f(on)
	}
	s.out.Send(on)
}

// Report sets OnOff to what the application observed (a wall switch); safe from any
// goroutine. Neither the output nor the listeners are told. OnTime and OffWaitTime
// follow the change as for a Level Control command (SetOnOffWithTimeReset), so a
// countdown started before cannot switch the lamp later.
func (s *Server) Report(on bool) error {
	return s.Env.Run(func() {
		s.out.Confirm(on)
		s.setReported(on)
	})
}

// setReported sets OnOff without telling the output or the listeners (Report, a revert).
func (s *Server) setReported(on bool) {
	if s.on == on {
		return
	}
	s.sceneTimer.Stop()
	s.on = on
	s.Notify(uint32(onoff.AttributeOnOff), false)
	s.persist()
	if !on && s.onTime != 0 {
		s.onTime = 0
		s.Notify(uint32(onoff.AttributeOnTime), false)
	}
	if on && s.onTime == 0 && s.offWaitTime != 0 {
		s.offWaitTime = 0
		s.Notify(uint32(onoff.AttributeOffWaitTime), false)
	}
	s.updateTimer()
}

// Stop ends the countdown and a pending scene recall; the endpoint is going away.
func (s *Server) Stop() {
	s.timer.Stop()
	s.sceneTimer.Stop()
	s.Flush()
}

// SetOnTime sets OnTime; only changes by more than 10 or to 0 are reportable.
func (s *Server) SetOnTime(v uint16) {
	if s.onTime == v {
		return
	}
	s.Notify(uint32(onoff.AttributeOnTime), delta(s.onTime, v) <= reportDelta && v != 0)
	s.onTime = v
	s.updateTimer()
}

// SetOffWaitTime sets OffWaitTime, with the reporting rule of SetOnTime.
func (s *Server) SetOffWaitTime(v uint16) {
	if s.offWaitTime == v {
		return
	}
	s.Notify(uint32(onoff.AttributeOffWaitTime), delta(s.offWaitTime, v) <= reportDelta && v != 0)
	s.offWaitTime = v
	s.updateTimer()
}

func delta(a, b uint16) uint16 {
	if a > b {
		return a - b
	}
	return b - a
}

// SetStartUpOnOff sets and persists StartUpOnOff.
func (s *Server) SetStartUpOnOff(v dm.Nullable[onoff.StartUpOnOffEnum]) error {
	if v == s.startUpOnOff {
		return nil
	}
	if err := s.Save(uint32(onoff.AttributeStartUpOnOff), endpoint.Stored8(v)); err != nil {
		return err
	}
	s.startUpOnOff = v
	s.Notify(uint32(onoff.AttributeStartUpOnOff), false)
	return nil
}

// SetOnOffWithTimeReset is SetOnOff with the OnTime/OffWaitTime rules for Level
// Control commands that turn the device on or off (CHIP SetOnOffWithTimeReset).
func (s *Server) SetOnOffWithTimeReset(on bool) {
	s.SetOnOff(on)
	if !on && s.onTime != 0 {
		s.onTime = 0
		s.updateTimer()
		s.Notify(uint32(onoff.AttributeOnTime), false)
	}
	if on && s.onTime == 0 && s.offWaitTime != 0 {
		s.offWaitTime = 0
		s.updateTimer()
		s.Notify(uint32(onoff.AttributeOffWaitTime), false)
	}
}

// setAttr16 sets an attribute as CHIP's SetAttributeValue: reportable when it changes.
func (s *Server) setAttr16(p *uint16, v uint16, attr onoff.AttributeID) {
	if *p != v {
		*p = v
		s.Notify(uint32(attr), false)
	}
}

func (s *Server) setGlobalScene(v bool) {
	if s.globalScene != v {
		s.globalScene = v
		s.Notify(uint32(onoff.AttributeGlobalSceneControl), false)
	}
}

func (s *Server) timerFired() {
	if s.on {
		if s.onTime == 0 {
			return
		}
		s.onTime--
		if s.onTime != 0 {
			s.Notify(uint32(onoff.AttributeOnTime), true)
			s.nextTick()
			return
		}
		s.Notify(uint32(onoff.AttributeOnTime), false)
		s.SetOffWaitTime(0)
		s.SetOnOff(false)
		return
	}
	if s.offWaitTime == 0 {
		return
	}
	s.offWaitTime--
	s.Notify(uint32(onoff.AttributeOffWaitTime), s.offWaitTime != 0)
	if s.offWaitTime != 0 {
		s.nextTick()
	}
}

// nextTick continues a running countdown from the last deadline, so a late tick is not added to the next.
func (s *Server) nextTick() {
	s.tickAt = s.tickAt.Add(tick)
	s.timer = s.Env.AfterFunc(s.tickAt.Sub(s.Env.Clock.Now()), s.timerFired)
}

// updateTimer runs the 1/10 s countdown while the active time is neither 0 nor 0xFFFF.
func (s *Server) updateTimer() {
	s.timer.Stop()
	t := s.offWaitTime
	if s.on {
		t = s.onTime
	}
	if t != 0 && t != 0xFFFF {
		s.tickAt = s.Env.Clock.Now().Add(tick)
		s.timer = s.Env.AfterFunc(tick, s.timerFired)
	}
}

// setFromCommand changes OnOff for a command, clearing the timer of the other state.
func (s *Server) setFromCommand(on bool) {
	if s.on == on {
		return
	}
	if on {
		s.SetOffWaitTime(0)
	} else {
		s.SetOnTime(0)
	}
	s.SetOnOff(on)
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch onoff.AttributeID(attr) {
	case onoff.AttributeOnOff:
		w.Bool(t, s.on)
	case onoff.AttributeGlobalSceneControl:
		w.Bool(t, s.globalScene)
	case onoff.AttributeOnTime:
		w.Uint(t, uint64(s.onTime))
	case onoff.AttributeOffWaitTime:
		w.Uint(t, uint64(s.offWaitTime))
	case onoff.AttributeStartUpOnOff:
		endpoint.PutNullable8(w, t, s.startUpOnOff)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if !s.lighting() {
		return im.UnsupportedWrite
	}
	switch onoff.AttributeID(attr) {
	case onoff.AttributeOnTime, onoff.AttributeOffWaitTime:
		v, err := endpoint.DecodeUint(r, 0xFFFF)
		if err != nil {
			return err
		}
		p := &s.onTime
		if onoff.AttributeID(attr) == onoff.AttributeOffWaitTime {
			p = &s.offWaitTime
		}
		if *p != uint16(v) {
			*p = uint16(v)
			s.updateTimer()
			s.Notify(attr, false)
		}
		return nil
	case onoff.AttributeStartUpOnOff:
		v, err := endpoint.DecodeNullableUint(r, 0xFE)
		if err != nil {
			return err
		}
		n := dm.Null[onoff.StartUpOnOffEnum]()
		if x, ok := v.Get(); ok {
			if x > uint64(onoff.StartUpOnOffToggle) {
				return im.ConstraintError
			}
			n = dm.NonNull(onoff.StartUpOnOffEnum(x))
		}
		return s.SetStartUpOnOff(n)
	}
	return im.UnsupportedWrite
}

// Invoke answers after the output took the new value (endpoint.Env.Command).
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	return s.Env.Command(ctx, func() (im.Response, error) { return s.invoke(ctx, cmd, r) })
}

func (s *Server) invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	if !slices.ContainsFunc(s.info.Accepted, func(c im.CommandInfo) bool { return c.ID == cmd }) {
		return im.Response{}, im.UnsupportedCommand
	}
	if !s.lighting() {
		switch onoff.CommandID(cmd) {
		case onoff.CommandOff:
			s.SetOnOff(false)
		case onoff.CommandOn:
			s.SetOnOff(true)
		case onoff.CommandToggle:
			s.SetOnOff(!s.on)
		default:
			return im.Response{}, im.UnsupportedCommand
		}
		return im.Response{}, nil
	}
	switch onoff.CommandID(cmd) {
	case onoff.CommandOff:
		s.handleOff()
	case onoff.CommandOn:
		s.handleOn()
	case onoff.CommandToggle:
		if s.on {
			s.handleOff()
		} else {
			s.handleOn()
		}
	case onoff.CommandOffWithEffect:
		var req onoff.OffWithEffectRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		return im.Response{}, s.offWithEffect(ctx.Fabric(), req)
	case onoff.CommandOnWithRecallGlobalScene:
		s.onWithRecallGlobalScene(ctx.Fabric())
	case onoff.CommandOnWithTimedOff:
		var req onoff.OnWithTimedOffRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		return im.Response{}, s.onWithTimedOff(req)
	default:
		return im.Response{}, im.UnsupportedCommand
	}
	return im.Response{}, nil
}

func (s *Server) handleOff() {
	s.setFromCommand(false)
	s.setAttr16(&s.onTime, 0, onoff.AttributeOnTime)
	s.updateTimer()
}

// handleOn: GlobalSceneControl becomes TRUE after a command sets OnOff to TRUE.
func (s *Server) handleOn() {
	s.setFromCommand(true)
	s.setGlobalScene(true)
	if s.onTime == 0 {
		s.setAttr16(&s.offWaitTime, 0, onoff.AttributeOffWaitTime)
	}
	s.updateTimer()
}

func (s *Server) offWithEffect(fabric uint8, req onoff.OffWithEffectRequest) error {
	if !s.globalScene {
		s.handleOff()
		return nil
	}
	if s.cfg.Scenes != nil {
		if err := s.cfg.Scenes.StoreGlobalScene(fabric); err != nil {
			s.Env.Log("endpoint %d: store global scene: %v", s.Env.Endpoint, err)
		}
	}
	if s.cfg.Effect != nil {
		if err := s.cfg.Effect(req.EffectIdentifier, uint8(req.EffectVariant)); err != nil {
			return err
		}
	}
	s.setGlobalScene(false)
	s.setFromCommand(false)
	s.setAttr16(&s.onTime, 0, onoff.AttributeOnTime)
	s.updateTimer()
	return nil
}

func (s *Server) onWithRecallGlobalScene(fabric uint8) {
	if s.globalScene {
		return // discarded
	}
	if s.cfg.Scenes == nil || s.cfg.Scenes.RecallGlobalScene(fabric) != nil {
		s.setFromCommand(true) // a scene that cannot be recalled still turns the device on
	}
	s.setGlobalScene(true)
	if s.onTime == 0 {
		s.setAttr16(&s.offWaitTime, 0, onoff.AttributeOffWaitTime)
	}
	s.updateTimer()
}

func (s *Server) onWithTimedOff(req onoff.OnWithTimedOffRequest) error {
	if req.OnTime > 0xFFFE || req.OffWaitTime > 0xFFFE {
		return im.ConstraintError
	}
	if req.OnOffControl&onoff.OnOffControlAcceptOnlyWhenOn != 0 && !s.on {
		return nil // discarded
	}
	wasOn := s.on
	if s.offWaitTime == 0 && !s.on {
		s.SetOnOff(true)
		s.setGlobalScene(true)
	}
	if wasOn {
		if s.onTime > 0 {
			s.SetOnTime(max(s.onTime, req.OnTime)) // timed on stays timed on
		} else {
			s.SetOnTime(req.OnTime)
		}
		s.SetOffWaitTime(req.OffWaitTime)
	} else if s.offWaitTime > 0 {
		s.SetOffWaitTime(min(s.offWaitTime, req.OffWaitTime)) // delayed off: OnTime ignored
	} else {
		s.SetOnTime(req.OnTime)
		s.SetOffWaitTime(req.OffWaitTime)
	}
	s.updateTimer()
	return nil
}

// SceneSave returns the scene extension field values (Scenes Management 1.4.9.4).
func (s *Server) SceneSave() []sm.AttributeValuePairStruct {
	v := uint8(0)
	if s.on {
		v = 1
	}
	return []sm.AttributeValuePairStruct{{AttributeID: dm.AttributeID(onoff.AttributeOnOff), ValueUnsigned8: dm.Some(v)}}
}

// SceneValidate checks pairs of an AddScene: only OnOff is a scene attribute here.
func (s *Server) SceneValidate(pairs []sm.AttributeValuePairStruct) error {
	for _, p := range pairs {
		if p.AttributeID != dm.AttributeID(onoff.AttributeOnOff) {
			return im.UnsupportedAttribute
		}
		if _, err := endpoint.SceneU8(p, 1); err != nil {
			return err
		}
	}
	return nil
}

// SceneApply recalls OnOff after d; pairs of other attributes are ignored.
func (s *Server) SceneApply(pairs []sm.AttributeValuePairStruct, d time.Duration) error {
	for _, p := range pairs {
		if p.AttributeID != dm.AttributeID(onoff.AttributeOnOff) {
			continue
		}
		v, ok := p.ValueUnsigned8.Get()
		if !ok {
			return im.InvalidCommand
		}
		if d > 0 {
			s.sceneTimer.Stop()
			s.sceneTarget = v != 0
			s.sceneTimer = s.Env.AfterFunc(d, func() { s.SetOnOff(s.sceneTarget) })
		} else {
			s.SetOnOff(v != 0)
		}
	}
	return nil
}

// SceneTransitionPending reports a scene recall still waiting for its transition time.
func (s *Server) SceneTransitionPending() bool { return s.sceneTimer.Active() }

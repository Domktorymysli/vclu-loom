// Package thermostat is the Thermostat cluster server (Application Cluster Specification
// 1.4.2, 4.3) for heating, cooling or both: the HEAT, COOL and AUTO features with
// LocalTemperature, the occupied setpoints, the absolute and user setpoint limits,
// MinSetpointDeadBand, ControlSequenceOfOperation, SystemMode (Off, Heat, Cool, Auto,
// optionally FanOnly and Dry), SetpointRaiseLower and, when configured,
// ThermostatRunningState. Setpoint, limit and deadband rules follow connectedhomeip
// Setpoints.cpp, ThermostatClusterHeatingSetpoints.cpp, ThermostatClusterCoolingSetpoints.cpp,
// ThermostatClusterSetpointsBase.cpp and ThermostatClusterWrite.cpp (commit 3e201930);
// matter.js counterpart: behaviors/thermostat. CONFORMANCE.md lists the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop unless
// their comment says otherwise.
package thermostat

import (
	"encoding/binary"
	"fmt"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Defaults and bounds in 0.01 °C (data model "temperature"; defaults of Thermostat.xml);
// DefaultDeadBand in 0.1 °C, as MinSetpointDeadBand.
const (
	MinTemperature      = -27315 // absolute zero
	DefaultAbsMinHeat   = 700
	DefaultAbsMaxHeat   = 3000
	DefaultHeatSetpoint = 2000
	DefaultAbsMinCool   = 1600
	DefaultAbsMaxCool   = 3200
	DefaultCoolSetpoint = 2600
	DefaultDeadBand     = 20
)

// Features this server implements.
const supported = tc.FeatureHeating | tc.FeatureCooling | tc.FeatureAutoMode

// Config configures the server.
type Config struct {
	// Features: FeatureHeating, FeatureCooling, FeatureAutoMode (needs both); 0 is heating only.
	Features tc.Feature
	// AbsMinHeat and AbsMaxHeat bound the heating setpoint; both 0 are 7.00 and 30.00 °C.
	AbsMinHeat, AbsMaxHeat int16
	// AbsMinCool and AbsMaxCool bound the cooling setpoint; both 0 are 16.00 and 32.00 °C.
	AbsMinCool, AbsMaxCool int16
	// DeadBand is MinSetpointDeadBand with AUTO, in 0.1 °C (0..127); 0 is 2.0 °C.
	DeadBand int8
	// Defaults used when nothing is stored.
	HeatingSetpoint int16             // 0 is 20.00 °C
	CoolingSetpoint int16             // 0 is 26.00 °C
	SystemMode      tc.SystemModeEnum // a mode the features allow
	// FanOnly and Dry add those SystemModes (an air conditioner's fan and dry programs).
	FanOnly, Dry bool
	// RunningState serves ThermostatRunningState (relays on or off, reported by the application).
	RunningState bool
	// Outputs get every new value, also the stored ones at start (not on a bridged Env),
	// outside the loop.
	SetHeatingSetpoint func(centi int16) error
	SetCoolingSetpoint func(centi int16) error
	SetSystemMode      func(mode tc.SystemModeEnum) error
}

// Server is the Thermostat cluster server.
type Server struct {
	endpoint.Base
	cfg     Config
	info    im.ClusterInfo
	heatOut *endpoint.Outlet[int16]
	coolOut *endpoint.Outlet[int16]
	modeOut *endpoint.Outlet[tc.SystemModeEnum]

	local   dm.Nullable[int16]
	sp      setpoints
	initial setpoints // the Config's values, for a store that cannot be repaired
	mode    tc.SystemModeEnum
	cso     tc.ControlSequenceOfOperationEnum
	running tc.RelayStateBitmap
}

// New loads the stored values and drives the outputs with them (not on a bridged Env).
func New(env *endpoint.Env, cfg Config) (*Server, error) {
	if cfg.Features == 0 {
		cfg.Features = tc.FeatureHeating
	}
	f := cfg.Features
	switch {
	case f&^supported != 0:
		return nil, fmt.Errorf("thermostat: features %#x not supported", uint32(f&^supported))
	case f&(tc.FeatureHeating|tc.FeatureCooling) == 0:
		return nil, fmt.Errorf("thermostat: neither heating nor cooling")
	case f&tc.FeatureAutoMode != 0 && f&(tc.FeatureHeating|tc.FeatureCooling) != tc.FeatureHeating|tc.FeatureCooling:
		return nil, fmt.Errorf("thermostat: AUTO needs heating and cooling")
	}
	for _, l := range []struct {
		v   *int16
		def int16
	}{{&cfg.AbsMinHeat, DefaultAbsMinHeat}, {&cfg.AbsMaxHeat, DefaultAbsMaxHeat},
		{&cfg.AbsMinCool, DefaultAbsMinCool}, {&cfg.AbsMaxCool, DefaultAbsMaxCool}} {
		if *l.v == 0 { // each limit its own default
			*l.v = l.def
		}
	}
	if cfg.AbsMinHeat < MinTemperature || cfg.AbsMinHeat > cfg.AbsMaxHeat {
		return nil, fmt.Errorf("thermostat: heat limits %d..%d", cfg.AbsMinHeat, cfg.AbsMaxHeat)
	}
	if cfg.AbsMinCool < MinTemperature || cfg.AbsMinCool > cfg.AbsMaxCool {
		return nil, fmt.Errorf("thermostat: cool limits %d..%d", cfg.AbsMinCool, cfg.AbsMaxCool)
	}
	if cfg.DeadBand == 0 {
		cfg.DeadBand = DefaultDeadBand
	}
	if cfg.DeadBand < 0 {
		return nil, fmt.Errorf("thermostat: deadband %d", cfg.DeadBand)
	}
	// The fix computes AbsMaxHeat + deadband and AbsMinCool - deadband in int16.
	if db := int32(cfg.DeadBand) * 10; f&tc.FeatureAutoMode != 0 &&
		(int32(cfg.AbsMaxHeat)+db > 32767 || int32(cfg.AbsMinCool)-db < MinTemperature) {
		return nil, fmt.Errorf("thermostat: limits %d..%d and %d..%d leave no room for the deadband in the temperature range",
			cfg.AbsMinHeat, cfg.AbsMaxHeat, cfg.AbsMinCool, cfg.AbsMaxCool)
	}
	if cfg.HeatingSetpoint == 0 {
		cfg.HeatingSetpoint = DefaultHeatSetpoint
	}
	if cfg.CoolingSetpoint == 0 {
		cfg.CoolingSetpoint = DefaultCoolSetpoint
	}
	s := &Server{Base: endpoint.NewBase(env, tc.ID), cfg: cfg, mode: cfg.SystemMode}
	p := setpoints{heat: f&tc.FeatureHeating != 0, cool: f&tc.FeatureCooling != 0, auto: f&tc.FeatureAutoMode != 0,
		db: int16(cfg.DeadBand) * 10, absHeat: limits{cfg.AbsMinHeat, cfg.AbsMaxHeat}, absCool: limits{cfg.AbsMinCool, cfg.AbsMaxCool}}
	p.heatL, p.coolL = p.absHeat, p.absCool
	p.heatSP, p.coolSP = p.heatL.clamp(cfg.HeatingSetpoint), p.coolL.clamp(cfg.CoolingSetpoint)
	if !p.repair() {
		return nil, fmt.Errorf("thermostat: limits leave no room for the %d deadband", p.db)
	}
	s.sp, s.initial = p, p
	s.cso = s.defaultCSO()
	if !s.modeAllowed(s.mode, s.cso) {
		return nil, fmt.Errorf("thermostat: system mode %d", cfg.SystemMode)
	}
	s.heatOut = endpoint.NewOutlet(env, "heating setpoint", cfg.SetHeatingSetpoint)
	s.heatOut.OnRevert(func(v int16) { s.revertSetpoint(tc.AttributeOccupiedHeatingSetpoint, v) })
	s.coolOut = endpoint.NewOutlet(env, "cooling setpoint", cfg.SetCoolingSetpoint)
	s.coolOut.OnRevert(func(v int16) { s.revertSetpoint(tc.AttributeOccupiedCoolingSetpoint, v) })
	s.modeOut = endpoint.NewOutlet(env, "system mode", cfg.SetSystemMode)
	s.modeOut.OnRevert(s.setModeReported)
	s.info = im.ClusterInfo{ID: tc.ID, Revision: tc.Revision, FeatureMap: uint32(f)}
	for _, a := range tc.Attributes {
		if s.serves(a.ID) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, c := range tc.Commands {
		if c.ID == tc.CommandSetpointRaiseLower && c.Direction == "commandToServer" {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	s.load()
	s.heatOut.Confirm(s.sp.heatSP)
	s.coolOut.Confirm(s.sp.coolSP)
	s.modeOut.Confirm(s.mode)
	if !env.Bridged {
		if s.sp.heat {
			s.heatOut.Send(s.sp.heatSP)
		}
		if s.sp.cool {
			s.coolOut.Send(s.sp.coolSP)
		}
		s.modeOut.Send(s.mode)
	}
	return s, nil
}

// repair makes start values valid, the heating side winning over the cooling one.
func (p *setpoints) repair() bool {
	var ch attrSet
	ch.add(tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit, tc.AttributeOccupiedHeatingSetpoint)
	if !p.heat {
		ch = 0
		ch.add(tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit, tc.AttributeOccupiedCoolingSetpoint)
	}
	return p.fix(&ch)
}

func (s *Server) serves(a tc.AttributeID) bool {
	switch a {
	case tc.AttributeLocalTemperature, tc.AttributeControlSequenceOfOperation, tc.AttributeSystemMode:
		return true
	case tc.AttributeAbsMinHeatSetpointLimit, tc.AttributeAbsMaxHeatSetpointLimit, tc.AttributeOccupiedHeatingSetpoint,
		tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit:
		return s.sp.heat
	case tc.AttributeAbsMinCoolSetpointLimit, tc.AttributeAbsMaxCoolSetpointLimit, tc.AttributeOccupiedCoolingSetpoint,
		tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit:
		return s.sp.cool
	case tc.AttributeMinSetpointDeadBand:
		return s.sp.auto
	case tc.AttributeThermostatRunningState:
		return s.cfg.RunningState
	}
	return false
}

// load reads the stored values. Absolute limits narrowed since (a new Config) pull the user
// limits inside; unordered limits raise the maximum (matter.js startup reconciliation); the
// setpoints are clamped into them; a deadband the stored values break is repaired as a
// heating change, and values that cannot be repaired give way to the Config's.
func (s *Server) load() {
	p := &s.sp
	if p.heat {
		p.heatL = s.loadLimits(tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit, p.heatL, p.absHeat)
		if v, ok := s.load16(tc.AttributeOccupiedHeatingSetpoint); ok {
			p.heatSP = v
		}
		p.heatSP = p.heatL.clamp(p.heatSP)
	}
	if p.cool {
		p.coolL = s.loadLimits(tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit, p.coolL, p.absCool)
		if v, ok := s.load16(tc.AttributeOccupiedCoolingSetpoint); ok {
			p.coolSP = v
		}
		p.coolSP = p.coolL.clamp(p.coolSP)
	}
	if !p.repair() {
		s.Env.Log("endpoint %d: stored setpoints break the deadband; back to the configured ones", s.Env.Endpoint)
		*p = s.initial
	}
	if v, ok := s.Load8(uint32(tc.AttributeControlSequenceOfOperation)); ok {
		if c, set := v.Get(); set && s.csoAllowed(tc.ControlSequenceOfOperationEnum(c)) {
			s.cso = tc.ControlSequenceOfOperationEnum(c)
		}
	}
	if v, ok := s.Load8(uint32(tc.AttributeSystemMode)); ok {
		if m, set := v.Get(); set && s.modeAllowed(tc.SystemModeEnum(m), s.cso) {
			s.mode = tc.SystemModeEnum(m)
		}
	}
	if !s.modeAllowed(s.mode, s.cso) {
		s.mode = tc.SystemModeOff
	}
}

func (s *Server) loadLimits(minID, maxID tc.AttributeID, l, abs limits) limits {
	if v, ok := s.load16(minID); ok {
		l.min = abs.clamp(v)
	}
	if v, ok := s.load16(maxID); ok {
		l.max = abs.clamp(v)
	}
	l.max = max(l.max, l.min)
	return l
}

func (s *Server) load16(a tc.AttributeID) (int16, bool) {
	b, ok := s.Load(uint32(a))
	if !ok || len(b) != 2 {
		return 0, false
	}
	return int16(binary.LittleEndian.Uint16(b)), true
}

func (s *Server) save16(a tc.AttributeID, v int16) {
	s.SaveLogged(uint32(a), binary.LittleEndian.AppendUint16(nil, uint16(v)))
}

func (s *Server) defaultCSO() tc.ControlSequenceOfOperationEnum {
	switch {
	case s.sp.heat && s.sp.cool:
		return tc.ControlSequenceOfOperationCoolingAndHeating
	case s.sp.cool:
		return tc.ControlSequenceOfOperationCoolingOnly
	}
	return tc.ControlSequenceOfOperationHeatingOnly
}

// csoAllowed: the sequences the features allow (4.3 ControlSequenceOfOperationEnum conformance).
func (s *Server) csoAllowed(c tc.ControlSequenceOfOperationEnum) bool {
	switch c {
	case tc.ControlSequenceOfOperationCoolingOnly, tc.ControlSequenceOfOperationCoolingWithReheat:
		return s.sp.cool
	case tc.ControlSequenceOfOperationHeatingOnly, tc.ControlSequenceOfOperationHeatingWithReheat:
		return s.sp.heat
	case tc.ControlSequenceOfOperationCoolingAndHeating, tc.ControlSequenceOfOperationCoolingAndHeatingWithReheat:
		return s.sp.heat && s.sp.cool
	}
	return false
}

// modeAllowed: the SystemModes of the features (CHIP SetSystemMode) that the sequence c
// allows (4.3 ControlSequenceOfOperationEnum: a cooling sequence has no Heat, a heating one
// no Cool); FanOnly and Dry when configured. EmergencyHeat, Precooling and
// Sleep are not offered (CONFORMANCE.md).
func (s *Server) modeAllowed(m tc.SystemModeEnum, c tc.ControlSequenceOfOperationEnum) bool {
	coolSeq := c == tc.ControlSequenceOfOperationCoolingOnly || c == tc.ControlSequenceOfOperationCoolingWithReheat
	heatSeq := c == tc.ControlSequenceOfOperationHeatingOnly || c == tc.ControlSequenceOfOperationHeatingWithReheat
	switch m {
	case tc.SystemModeOff:
		return true
	case tc.SystemModeHeat:
		return s.sp.heat && !coolSeq
	case tc.SystemModeCool:
		return s.sp.cool && !heatSeq
	case tc.SystemModeAuto:
		return s.sp.auto // any sequence, as CHIP and matter.js (CONFORMANCE.md)
	case tc.SystemModeFanOnly:
		return s.cfg.FanOnly
	case tc.SystemModeDry:
		return s.cfg.Dry
	}
	return false
}

// LocalTemperature returns the LocalTemperature attribute (null: no reading).
func (s *Server) LocalTemperature() dm.Nullable[int16] { return s.local }

// OccupiedHeatingSetpoint and OccupiedCoolingSetpoint return the setpoints.
func (s *Server) OccupiedHeatingSetpoint() int16 { return s.sp.heatSP }
func (s *Server) OccupiedCoolingSetpoint() int16 { return s.sp.coolSP }

// MinHeatSetpointLimit and MaxHeatSetpointLimit return the user heat limits.
func (s *Server) MinHeatSetpointLimit() int16 { return s.sp.heatL.min }
func (s *Server) MaxHeatSetpointLimit() int16 { return s.sp.heatL.max }

// MinCoolSetpointLimit and MaxCoolSetpointLimit return the user cool limits.
func (s *Server) MinCoolSetpointLimit() int16 { return s.sp.coolL.min }
func (s *Server) MaxCoolSetpointLimit() int16 { return s.sp.coolL.max }

// AbsMinHeatSetpointLimit and AbsMaxHeatSetpointLimit return the fixed heat limits.
func (s *Server) AbsMinHeatSetpointLimit() int16 { return s.sp.absHeat.min }
func (s *Server) AbsMaxHeatSetpointLimit() int16 { return s.sp.absHeat.max }

// AbsMinCoolSetpointLimit and AbsMaxCoolSetpointLimit return the fixed cool limits.
func (s *Server) AbsMinCoolSetpointLimit() int16 { return s.sp.absCool.min }
func (s *Server) AbsMaxCoolSetpointLimit() int16 { return s.sp.absCool.max }

// MinSetpointDeadBand returns the deadband in 0.1 °C.
func (s *Server) MinSetpointDeadBand() int8 { return int8(s.sp.db / 10) }

// SystemMode returns the SystemMode attribute.
func (s *Server) SystemMode() tc.SystemModeEnum { return s.mode }

// ControlSequenceOfOperation returns the ControlSequenceOfOperation attribute.
func (s *Server) ControlSequenceOfOperation() tc.ControlSequenceOfOperationEnum { return s.cso }

// RunningState returns the ThermostatRunningState attribute.
func (s *Server) RunningState() tc.RelayStateBitmap { return s.running }

// SetLocalTemperature sets LocalTemperature; below absolute zero is CONSTRAINT_ERROR.
func (s *Server) SetLocalTemperature(v dm.Nullable[int16]) error {
	if x, ok := v.Get(); ok && x < MinTemperature {
		return im.ConstraintError
	}
	if v != s.local {
		s.local = v
		s.Notify(uint32(tc.AttributeLocalTemperature), false)
	}
	return nil
}

// change applies edit to a copy of the setpoints, repairs it (fix) and keeps it when valid,
// else CONSTRAINT_ERROR and nothing changes (CHIP: a write changes a copy, SaveSetpoints
// refuses an invalid one). Changed setpoints go to their outputs.
func (s *Server) change(edit func(p *setpoints, ch *attrSet) error) error {
	p := s.sp
	var ch attrSet
	if err := edit(&p, &ch); err != nil {
		return err
	}
	if !p.fix(&ch) {
		return im.ConstraintError
	}
	s.commit(p, 0, true)
	return nil
}

var setpointAttrs = []tc.AttributeID{
	tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit, tc.AttributeOccupiedHeatingSetpoint,
	tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit, tc.AttributeOccupiedCoolingSetpoint,
}

func (p *setpoints) get(a tc.AttributeID) int16 {
	switch a {
	case tc.AttributeMinHeatSetpointLimit:
		return p.heatL.min
	case tc.AttributeMaxHeatSetpointLimit:
		return p.heatL.max
	case tc.AttributeOccupiedHeatingSetpoint:
		return p.heatSP
	case tc.AttributeMinCoolSetpointLimit:
		return p.coolL.min
	case tc.AttributeMaxCoolSetpointLimit:
		return p.coolL.max
	}
	return p.coolSP
}

// commit makes p current: changed values are reported and persisted; with send, a changed
// setpoint goes to its output, unless reported says it came from the device (then it is
// confirmed). Without send (a revert) the outputs are left alone.
func (s *Server) commit(p setpoints, reported attrSet, send bool) {
	old := s.sp
	s.sp = p
	for _, a := range setpointAttrs {
		if v := p.get(a); v != old.get(a) {
			s.Notify(uint32(a), false)
			s.save16(a, v)
		}
	}
	for _, o := range []struct {
		a   tc.AttributeID
		on  bool
		out *endpoint.Outlet[int16]
	}{{tc.AttributeOccupiedHeatingSetpoint, p.heat, s.heatOut}, {tc.AttributeOccupiedCoolingSetpoint, p.cool, s.coolOut}} {
		v := p.get(o.a)
		switch {
		case !o.on || !send:
		case reported.has(o.a):
			o.out.Confirm(v)
		case v != old.get(o.a):
			o.out.Send(v)
		}
	}
}

// setSetpoint writes OccupiedHeating/CoolingSetpoint: outside the user limits it is
// CONSTRAINT_ERROR (Setpoints::ChangeRange without clamping); with AUTO the other setpoint
// moves to keep the deadband.
func (s *Server) setSetpoint(a tc.AttributeID, v int16) error {
	return s.change(func(p *setpoints, ch *attrSet) error {
		switch {
		case a == tc.AttributeOccupiedHeatingSetpoint && p.heat:
			if !p.heatL.ok(v) {
				return im.ConstraintError
			}
			p.heatSP = v
		case a == tc.AttributeOccupiedCoolingSetpoint && p.cool:
			if !p.coolL.ok(v) {
				return im.ConstraintError
			}
			p.coolSP = v
		default:
			return im.UnsupportedAttribute
		}
		ch.add(a)
		return nil
	})
}

// setLimit writes a user limit: outside the absolute limits it is CONSTRAINT_ERROR
// (Setpoints::ChangeLimits); the other limit, the deadband and the setpoints follow (fix).
func (s *Server) setLimit(a tc.AttributeID, v int16) error {
	return s.change(func(p *setpoints, ch *attrSet) error {
		var l *limits
		abs := p.absHeat
		switch a {
		case tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit:
			if !p.heat {
				return im.UnsupportedAttribute
			}
			l = &p.heatL
		default:
			if !p.cool {
				return im.UnsupportedAttribute
			}
			l, abs = &p.coolL, p.absCool
		}
		if !abs.ok(v) {
			return im.ConstraintError
		}
		if a == tc.AttributeMinHeatSetpointLimit || a == tc.AttributeMinCoolSetpointLimit {
			l.min = v
		} else {
			l.max = v
		}
		ch.add(a)
		return nil
	})
}

// SetOccupiedHeatingSetpoint and SetOccupiedCoolingSetpoint change a setpoint as a write does.
func (s *Server) SetOccupiedHeatingSetpoint(v int16) error {
	return s.setSetpoint(tc.AttributeOccupiedHeatingSetpoint, v)
}
func (s *Server) SetOccupiedCoolingSetpoint(v int16) error {
	return s.setSetpoint(tc.AttributeOccupiedCoolingSetpoint, v)
}

// SetMinHeatSetpointLimit changes MinHeatSetpointLimit (Setpoints::ChangeLimits): outside
// the absolute limits it is CONSTRAINT_ERROR; above the maximum it raises the maximum; the
// setpoint is clamped into the new limits. The other limit setters work alike.
func (s *Server) SetMinHeatSetpointLimit(v int16) error {
	return s.setLimit(tc.AttributeMinHeatSetpointLimit, v)
}
func (s *Server) SetMaxHeatSetpointLimit(v int16) error {
	return s.setLimit(tc.AttributeMaxHeatSetpointLimit, v)
}
func (s *Server) SetMinCoolSetpointLimit(v int16) error {
	return s.setLimit(tc.AttributeMinCoolSetpointLimit, v)
}
func (s *Server) SetMaxCoolSetpointLimit(v int16) error {
	return s.setLimit(tc.AttributeMaxCoolSetpointLimit, v)
}

// SetSystemMode changes SystemMode and tells the output; a mode the features or the
// sequence do not allow is CONSTRAINT_ERROR.
func (s *Server) SetSystemMode(m tc.SystemModeEnum) error {
	if !s.modeAllowed(m, s.cso) {
		return im.ConstraintError
	}
	if m != s.mode {
		s.setModeReported(m)
		s.modeOut.Send(m)
	}
	return nil
}

func (s *Server) setModeReported(m tc.SystemModeEnum) {
	if m == s.mode {
		return
	}
	s.mode = m
	s.Notify(uint32(tc.AttributeSystemMode), false)
	s.SaveLogged(uint32(tc.AttributeSystemMode), []byte{byte(m)})
}

// SetControlSequenceOfOperation sets the sequence: one the features do not allow is
// CONSTRAINT_ERROR, one that would rule out the current SystemMode INVALID_IN_STATE.
func (s *Server) SetControlSequenceOfOperation(c tc.ControlSequenceOfOperationEnum) error {
	if !s.csoAllowed(c) {
		return im.ConstraintError
	}
	if !s.modeAllowed(s.mode, c) {
		return im.InvalidInState
	}
	if c != s.cso {
		s.cso = c
		s.Notify(uint32(tc.AttributeControlSequenceOfOperation), false)
		s.SaveLogged(uint32(tc.AttributeControlSequenceOfOperation), []byte{byte(c)})
	}
	return nil
}

// SetRunningState sets ThermostatRunningState; relays of a feature the thermostat lacks, or
// bits beyond the bitmap, are CONSTRAINT_ERROR (CHIP SetRunningState); without
// Config.RunningState it is UNSUPPORTED_ATTRIBUTE.
func (s *Server) SetRunningState(b tc.RelayStateBitmap) error {
	const (
		heating = tc.RelayStateHeat | tc.RelayStateHeatStage2
		cooling = tc.RelayStateCool | tc.RelayStateCoolStage2
	)
	if !s.cfg.RunningState {
		return im.UnsupportedAttribute
	}
	if b&cooling != 0 && !s.sp.cool || b&heating != 0 && !s.sp.heat || b&^tc.RelayStateBitmap(0x7F) != 0 {
		return im.ConstraintError
	}
	if b != s.running {
		s.running = b
		s.Notify(uint32(tc.AttributeThermostatRunningState), false)
	}
	return nil
}

// ReportLocalTemperature sets LocalTemperature from the application; safe from any goroutine.
func (s *Server) ReportLocalTemperature(centi int16) error {
	return s.reportLocal(dm.NonNull(centi))
}

// ReportLocalTemperatureUnknown sets LocalTemperature to null; safe from any goroutine.
func (s *Server) ReportLocalTemperatureUnknown() error { return s.reportLocal(dm.Null[int16]()) }

func (s *Server) reportLocal(v dm.Nullable[int16]) error {
	return s.Env.Run(func() {
		if err := s.SetLocalTemperature(v); err != nil {
			s.Env.Log("endpoint %d: LocalTemperature %v: %v", s.Env.Endpoint, v, err)
		}
	})
}

// ReportHeatingSetpoint sets the heating setpoint seen at the device, clamped to the user
// limits; its output is not told. With AUTO a cooling setpoint closer than the deadband is
// moved (and sent to its output). Safe from any goroutine.
func (s *Server) ReportHeatingSetpoint(centi int16) error {
	return s.Env.Run(func() { s.reportSetpoint(tc.AttributeOccupiedHeatingSetpoint, centi) })
}

// ReportCoolingSetpoint is ReportHeatingSetpoint for the cooling setpoint.
func (s *Server) ReportCoolingSetpoint(centi int16) error {
	return s.Env.Run(func() { s.reportSetpoint(tc.AttributeOccupiedCoolingSetpoint, centi) })
}

// reportSetpoint sets a setpoint from the device (Report): clamped, then fixed as a change of
// that setpoint; the other setpoint moved by the deadband goes to its output.
func (s *Server) reportSetpoint(a tc.AttributeID, v int16) {
	p := s.sp
	l, sp := &p.heatL, &p.heatSP
	if a == tc.AttributeOccupiedCoolingSetpoint {
		l, sp = &p.coolL, &p.coolSP
	}
	if a == tc.AttributeOccupiedHeatingSetpoint && !p.heat || a == tc.AttributeOccupiedCoolingSetpoint && !p.cool {
		s.Env.Log("endpoint %d: reported setpoint %#x not served", s.Env.Endpoint, a)
		return
	}
	*sp = l.clamp(v)
	if *sp != v {
		s.Env.Log("endpoint %d: reported setpoint %d outside %d..%d", s.Env.Endpoint, v, l.min, l.max)
	}
	var ch attrSet
	ch.add(a)
	if !p.fix(&ch) {
		s.Env.Log("endpoint %d: reported setpoint %d breaks the deadband", s.Env.Endpoint, v)
		return
	}
	s.commit(p, ch&(1<<a), true)
}

// revertSetpoint puts a setpoint whose callback failed back to its last confirmed value v,
// clamped into its limits and, with AUTO, kept a deadband from the other setpoint as it is
// now. It neither sends nor confirms, and never moves the other setpoint: two failing
// callbacks cannot drive each other back and forth.
func (s *Server) revertSetpoint(a tc.AttributeID, v int16) {
	p := s.sp
	db := int32(0)
	if p.auto {
		db = int32(p.db)
	}
	if a == tc.AttributeOccupiedHeatingSetpoint {
		l := p.heatL
		if p.auto {
			l.max = int16(min(int32(l.max), int32(p.coolSP)-db)) // >= heatSP >= l.min: p is valid
		}
		p.heatSP = l.clamp(v)
	} else {
		l := p.coolL
		if p.auto {
			l.min = int16(max(int32(l.min), int32(p.heatSP)+db))
		}
		p.coolSP = l.clamp(v)
	}
	s.commit(p, 0, false)
}

// ReportSystemMode sets the mode seen at the device (one this thermostat allows; others are
// logged and dropped); the output is not told. Safe from any goroutine.
func (s *Server) ReportSystemMode(m tc.SystemModeEnum) error {
	return s.Env.Run(func() {
		if !s.modeAllowed(m, s.cso) {
			s.Env.Log("endpoint %d: reported system mode %d not supported", s.Env.Endpoint, m)
			return
		}
		s.modeOut.Confirm(m)
		s.setModeReported(m)
	})
}

// ReportHeating and ReportCooling set the Heat or Cool relay of ThermostatRunningState
// (ignored without Config.RunningState or the feature); safe from any goroutine.
func (s *Server) ReportHeating(on bool) error { return s.reportRelay(tc.RelayStateHeat, on) }
func (s *Server) ReportCooling(on bool) error { return s.reportRelay(tc.RelayStateCool, on) }

func (s *Server) reportRelay(bit tc.RelayStateBitmap, on bool) error {
	return s.Env.Run(func() {
		b := s.running &^ bit
		if on {
			b |= bit
		}
		_ = s.SetRunningState(b)
	})
}

// ReportRunningState sets the whole ThermostatRunningState (fan and stage-2 relays too);
// values the thermostat cannot have are logged and dropped. Safe from any goroutine.
func (s *Server) ReportRunningState(b tc.RelayStateBitmap) error {
	return s.Env.Run(func() {
		if err := s.SetRunningState(b); err != nil {
			s.Env.Log("endpoint %d: running state %#x: %v", s.Env.Endpoint, b, err)
		}
	})
}

// Stop writes pending values; the endpoint is going away.
func (s *Server) Stop() { s.Flush() }

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	a := tc.AttributeID(attr)
	if !s.serves(a) {
		return im.UnsupportedAttribute
	}
	switch a {
	case tc.AttributeLocalTemperature:
		if v, ok := s.local.Get(); ok {
			w.Int(t, int64(v))
		} else {
			w.Null(t)
		}
	case tc.AttributeAbsMinHeatSetpointLimit:
		w.Int(t, int64(s.sp.absHeat.min))
	case tc.AttributeAbsMaxHeatSetpointLimit:
		w.Int(t, int64(s.sp.absHeat.max))
	case tc.AttributeAbsMinCoolSetpointLimit:
		w.Int(t, int64(s.sp.absCool.min))
	case tc.AttributeAbsMaxCoolSetpointLimit:
		w.Int(t, int64(s.sp.absCool.max))
	case tc.AttributeMinSetpointDeadBand:
		w.Int(t, int64(s.MinSetpointDeadBand()))
	case tc.AttributeControlSequenceOfOperation:
		w.Uint(t, uint64(s.cso))
	case tc.AttributeSystemMode:
		w.Uint(t, uint64(s.mode))
	case tc.AttributeThermostatRunningState:
		w.Uint(t, uint64(s.running))
	default:
		w.Int(t, int64(s.sp.get(a)))
	}
	return w.Err()
}

// decodeTemperature reads an int16 temperature; another type (null too) is INVALID_DATA_TYPE.
func decodeTemperature(r *tlv.Reader) (int16, error) {
	var v int64
	switch r.Kind() {
	case tlv.KindInt:
		x, err := r.Int()
		if err != nil {
			return 0, im.InvalidDataType
		}
		v = x
	case tlv.KindUint:
		x, err := r.Uint()
		if err != nil {
			return 0, im.InvalidDataType
		}
		v = int64(min(x, 1<<16))
	default:
		return 0, im.InvalidDataType
	}
	if v < MinTemperature || v > 32767 {
		return 0, im.ConstraintError
	}
	return int16(v), nil
}

// Write answers at once: the IM cannot hold a write response (unlike an invoke), so a
// failed output only reverts the value (CONFORMANCE.md). MinSetpointDeadBand is not
// writable (its write is optional in 1.4.2; CHIP ignores such writes).
func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	a := tc.AttributeID(attr)
	switch a {
	case tc.AttributeOccupiedHeatingSetpoint, tc.AttributeOccupiedCoolingSetpoint,
		tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit,
		tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit:
		if !s.serves(a) {
			return im.UnsupportedAttribute
		}
		v, err := decodeTemperature(r)
		if err != nil {
			return err
		}
		if a == tc.AttributeOccupiedHeatingSetpoint || a == tc.AttributeOccupiedCoolingSetpoint {
			return s.setSetpoint(a, v)
		}
		return s.setLimit(a, v)
	case tc.AttributeSystemMode:
		v, err := endpoint.DecodeUint(r, 0xFF)
		if err != nil {
			return err
		}
		return s.SetSystemMode(tc.SystemModeEnum(v))
	case tc.AttributeControlSequenceOfOperation:
		v, err := endpoint.DecodeUint(r, 0xFF)
		if err != nil {
			return err
		}
		return s.SetControlSequenceOfOperation(tc.ControlSequenceOfOperationEnum(v))
	}
	return im.UnsupportedWrite
}

// Invoke answers SetpointRaiseLower after the outputs took the new setpoints (endpoint.Env.Command).
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	if tc.CommandID(cmd) != tc.CommandSetpointRaiseLower {
		return im.Response{}, im.UnsupportedCommand
	}
	var req tc.SetpointRaiseLowerRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	return s.Env.Command(ctx, func() (im.Response, error) { return im.Response{}, s.raiseLower(req) })
}

// raiseLower moves the heating (Heat), cooling (Cool) or both (Both) setpoints by Amount ×
// 0.1 °C, clamped to the limits, then keeps the deadband; a mode the server has no setpoint
// for, or an unknown one, is INVALID_COMMAND (ThermostatClusterSetpointsBase.cpp).
func (s *Server) raiseLower(req tc.SetpointRaiseLowerRequest) error {
	var heat, cool bool
	switch req.Mode {
	case tc.SetpointRaiseLowerModeHeat:
		heat = s.sp.heat
	case tc.SetpointRaiseLowerModeCool:
		cool = s.sp.cool
	case tc.SetpointRaiseLowerModeBoth:
		heat, cool = s.sp.heat, s.sp.cool
	}
	if !heat && !cool {
		return im.InvalidCommand
	}
	delta := int32(req.Amount) * 10
	return s.change(func(p *setpoints, ch *attrSet) error {
		if heat {
			p.heatSP = clamp32(int32(p.heatSP)+delta, p.heatL)
			ch.add(tc.AttributeOccupiedHeatingSetpoint)
		}
		if cool {
			p.coolSP = clamp32(int32(p.coolSP)+delta, p.coolL)
			ch.add(tc.AttributeOccupiedCoolingSetpoint)
		}
		return nil
	})
}

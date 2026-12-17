// Package thermostat is the Thermostat cluster server (Application Cluster Specification
// 1.4.2, 4.3) for a heating-only thermostat: the HEAT feature with LocalTemperature,
// OccupiedHeatingSetpoint, the absolute and user heat setpoint limits,
// ControlSequenceOfOperation, SystemMode Off and Heat, SetpointRaiseLower and, when
// configured, ThermostatRunningState. Setpoint and limit rules follow connectedhomeip
// Setpoints.cpp, ThermostatClusterHeatingSetpoints.cpp, ThermostatClusterSetpointsBase.cpp
// and ThermostatClusterWrite.cpp (commit 3e201930); matter.js counterpart:
// behaviors/thermostat. CONFORMANCE.md lists the tests.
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

// Defaults and bounds in 0.01 °C (data model "temperature"; defaults of Thermostat.xml).
const (
	MinTemperature      = -27315 // absolute zero
	DefaultAbsMinHeat   = 700
	DefaultAbsMaxHeat   = 3000
	DefaultHeatSetpoint = 2000
)

// Config configures the server.
type Config struct {
	// AbsMinHeat and AbsMaxHeat bound the heating setpoint; 0 is 7.00 and 30.00 °C respectively.
	AbsMinHeat, AbsMaxHeat int16
	// Defaults used when nothing is stored.
	HeatingSetpoint int16             // 0 is 20.00 °C
	SystemMode      tc.SystemModeEnum // Off or Heat
	// RunningState serves ThermostatRunningState (heating on or off, reported by the application).
	RunningState bool
	// Outputs get every new value, also the stored ones at start (not on a bridged Env),
	// outside the loop.
	SetHeatingSetpoint func(centi int16) error
	SetSystemMode      func(mode tc.SystemModeEnum) error
}

// Server is the Thermostat cluster server.
type Server struct {
	endpoint.Base
	cfg     Config
	info    im.ClusterInfo
	spOut   *endpoint.Outlet[int16]
	modeOut *endpoint.Outlet[tc.SystemModeEnum]

	local          dm.Nullable[int16]
	absMin, absMax int16
	min, max       int16
	setpoint       int16
	mode           tc.SystemModeEnum
	cso            tc.ControlSequenceOfOperationEnum
	running        tc.RelayStateBitmap
}

// New loads the stored values and drives the outputs with them (not on a bridged Env).
func New(env *endpoint.Env, cfg Config) (*Server, error) {
	if cfg.AbsMinHeat == 0 {
		cfg.AbsMinHeat = DefaultAbsMinHeat
	}
	if cfg.AbsMaxHeat == 0 {
		cfg.AbsMaxHeat = DefaultAbsMaxHeat
	}
	if cfg.AbsMinHeat < MinTemperature || cfg.AbsMinHeat > cfg.AbsMaxHeat {
		return nil, fmt.Errorf("thermostat: heat limits %d..%d", cfg.AbsMinHeat, cfg.AbsMaxHeat)
	}
	if cfg.HeatingSetpoint == 0 {
		cfg.HeatingSetpoint = DefaultHeatSetpoint
	}
	if !validMode(cfg.SystemMode) {
		return nil, fmt.Errorf("thermostat: system mode %d", cfg.SystemMode)
	}
	s := &Server{Base: endpoint.NewBase(env, tc.ID), cfg: cfg, absMin: cfg.AbsMinHeat, absMax: cfg.AbsMaxHeat,
		min: cfg.AbsMinHeat, max: cfg.AbsMaxHeat, mode: cfg.SystemMode, cso: tc.ControlSequenceOfOperationHeatingOnly}
	s.setpoint = clamp(cfg.HeatingSetpoint, s.min, s.max)
	s.spOut = endpoint.NewOutlet(env, "heating setpoint", cfg.SetHeatingSetpoint)
	// A limit written meanwhile may exclude the last confirmed value: clamp it (4.3 user limits).
	s.spOut.OnRevert(func(v int16) { s.setSetpointReported(clamp(v, s.min, s.max)) })
	s.modeOut = endpoint.NewOutlet(env, "system mode", cfg.SetSystemMode)
	s.modeOut.OnRevert(s.setModeReported)
	s.info = im.ClusterInfo{ID: tc.ID, Revision: tc.Revision, FeatureMap: uint32(tc.FeatureHeating)}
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
	s.spOut.Confirm(s.setpoint)
	s.modeOut.Confirm(s.mode)
	if !env.Bridged {
		s.spOut.Send(s.setpoint)
		s.modeOut.Send(s.mode)
	}
	return s, nil
}

func (s *Server) serves(a tc.AttributeID) bool {
	switch a {
	case tc.AttributeLocalTemperature, tc.AttributeAbsMinHeatSetpointLimit, tc.AttributeAbsMaxHeatSetpointLimit,
		tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit,
		tc.AttributeControlSequenceOfOperation, tc.AttributeSystemMode:
		return true
	case tc.AttributeThermostatRunningState:
		return s.cfg.RunningState
	}
	return false
}

// load reads the stored values. Absolute limits narrowed since (a new Config) pull the user
// limits inside; unordered limits raise the maximum (matter.js startup reconciliation); the
// setpoint is clamped into them.
func (s *Server) load() {
	if v, ok := s.load16(tc.AttributeMinHeatSetpointLimit); ok {
		s.min = clamp(v, s.absMin, s.absMax)
	}
	if v, ok := s.load16(tc.AttributeMaxHeatSetpointLimit); ok {
		s.max = clamp(v, s.absMin, s.absMax)
	}
	s.max = max(s.max, s.min)
	if v, ok := s.load16(tc.AttributeOccupiedHeatingSetpoint); ok {
		s.setpoint = v
	}
	s.setpoint = clamp(s.setpoint, s.min, s.max)
	if v, ok := s.Load8(uint32(tc.AttributeSystemMode)); ok {
		if m, set := v.Get(); set && validMode(tc.SystemModeEnum(m)) {
			s.mode = tc.SystemModeEnum(m)
		}
	}
	if v, ok := s.Load8(uint32(tc.AttributeControlSequenceOfOperation)); ok {
		if c, set := v.Get(); set && validCSO(tc.ControlSequenceOfOperationEnum(c)) {
			s.cso = tc.ControlSequenceOfOperationEnum(c)
		}
	}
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

func clamp(v, lo, hi int16) int16 { return min(max(v, lo), hi) }

// validMode: the modes of a heating-only thermostat with neither AUTO nor the optional modes.
func validMode(m tc.SystemModeEnum) bool { return m == tc.SystemModeOff || m == tc.SystemModeHeat }

// validCSO: the heating sequences (a heating-only thermostat, TC_TSTAT_2_2 step 12).
func validCSO(c tc.ControlSequenceOfOperationEnum) bool {
	return c == tc.ControlSequenceOfOperationHeatingOnly || c == tc.ControlSequenceOfOperationHeatingWithReheat
}

// LocalTemperature returns the LocalTemperature attribute (null: no reading).
func (s *Server) LocalTemperature() dm.Nullable[int16] { return s.local }

// OccupiedHeatingSetpoint returns the OccupiedHeatingSetpoint attribute.
func (s *Server) OccupiedHeatingSetpoint() int16 { return s.setpoint }

// MinHeatSetpointLimit and MaxHeatSetpointLimit return the user limits.
func (s *Server) MinHeatSetpointLimit() int16 { return s.min }
func (s *Server) MaxHeatSetpointLimit() int16 { return s.max }

// AbsMinHeatSetpointLimit and AbsMaxHeatSetpointLimit return the fixed limits.
func (s *Server) AbsMinHeatSetpointLimit() int16 { return s.absMin }
func (s *Server) AbsMaxHeatSetpointLimit() int16 { return s.absMax }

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

// SetOccupiedHeatingSetpoint changes the setpoint as a write does: outside the user
// limits it is CONSTRAINT_ERROR (Setpoints::ChangeRange without clamping); the output is told.
func (s *Server) SetOccupiedHeatingSetpoint(v int16) error {
	if v < s.min || v > s.max {
		return im.ConstraintError
	}
	s.setSetpoint(v)
	return nil
}

func (s *Server) setSetpoint(v int16) {
	if v == s.setpoint {
		return
	}
	s.setSetpointReported(v)
	s.spOut.Send(v)
}

// setSetpointReported sets the setpoint without telling the output (Report, a revert).
func (s *Server) setSetpointReported(v int16) {
	if v == s.setpoint {
		return
	}
	s.setpoint = v
	s.Notify(uint32(tc.AttributeOccupiedHeatingSetpoint), false)
	s.save16(tc.AttributeOccupiedHeatingSetpoint, v)
}

// SetMinHeatSetpointLimit changes MinHeatSetpointLimit (Setpoints::ChangeLimits): outside
// the absolute limits it is CONSTRAINT_ERROR; above the maximum it raises the maximum; the
// setpoint is clamped into the new limits.
func (s *Server) SetMinHeatSetpointLimit(v int16) error {
	if v < s.absMin || v > s.absMax {
		return im.ConstraintError
	}
	s.setLimit(&s.min, v, tc.AttributeMinHeatSetpointLimit)
	if s.max < s.min {
		s.setLimit(&s.max, s.min, tc.AttributeMaxHeatSetpointLimit)
	}
	s.setSetpoint(clamp(s.setpoint, s.min, s.max))
	return nil
}

// SetMaxHeatSetpointLimit is SetMinHeatSetpointLimit for the maximum; below the minimum it
// lowers the minimum.
func (s *Server) SetMaxHeatSetpointLimit(v int16) error {
	if v < s.absMin || v > s.absMax {
		return im.ConstraintError
	}
	s.setLimit(&s.max, v, tc.AttributeMaxHeatSetpointLimit)
	if s.min > s.max {
		s.setLimit(&s.min, s.max, tc.AttributeMinHeatSetpointLimit)
	}
	s.setSetpoint(clamp(s.setpoint, s.min, s.max))
	return nil
}

func (s *Server) setLimit(p *int16, v int16, a tc.AttributeID) {
	if *p != v {
		*p = v
		s.Notify(uint32(a), false)
		s.save16(a, v)
	}
}

// SetSystemMode changes SystemMode and tells the output; a mode other than Off and
// Heat is CONSTRAINT_ERROR.
func (s *Server) SetSystemMode(m tc.SystemModeEnum) error {
	if !validMode(m) {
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

// SetControlSequenceOfOperation sets the sequence; a cooling sequence is CONSTRAINT_ERROR.
func (s *Server) SetControlSequenceOfOperation(c tc.ControlSequenceOfOperationEnum) error {
	if !validCSO(c) {
		return im.ConstraintError
	}
	if c != s.cso {
		s.cso = c
		s.Notify(uint32(tc.AttributeControlSequenceOfOperation), false)
		s.SaveLogged(uint32(tc.AttributeControlSequenceOfOperation), []byte{byte(c)})
	}
	return nil
}

// SetRunningState sets ThermostatRunningState; relays of cooling, or bits beyond the
// bitmap, are CONSTRAINT_ERROR (CHIP SetRunningState without COOL); without
// Config.RunningState it is UNSUPPORTED_ATTRIBUTE.
func (s *Server) SetRunningState(b tc.RelayStateBitmap) error {
	const cooling = tc.RelayStateCool | tc.RelayStateCoolStage2
	if !s.cfg.RunningState {
		return im.UnsupportedAttribute
	}
	if b&cooling != 0 || b&^tc.RelayStateBitmap(0x7F) != 0 {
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

// ReportHeatingSetpoint sets the setpoint seen at the device, clamped to the user limits;
// the output is not told. Safe from any goroutine.
func (s *Server) ReportHeatingSetpoint(centi int16) error {
	return s.Env.Run(func() {
		v := clamp(centi, s.min, s.max)
		if v != centi {
			s.Env.Log("endpoint %d: reported setpoint %d outside %d..%d", s.Env.Endpoint, centi, s.min, s.max)
		}
		s.spOut.Confirm(v)
		s.setSetpointReported(v)
	})
}

// ReportSystemMode sets the mode seen at the device (Off or Heat; others are logged and
// dropped); the output is not told. Safe from any goroutine.
func (s *Server) ReportSystemMode(m tc.SystemModeEnum) error {
	return s.Env.Run(func() {
		if !validMode(m) {
			s.Env.Log("endpoint %d: reported system mode %d not supported", s.Env.Endpoint, m)
			return
		}
		s.modeOut.Confirm(m)
		s.setModeReported(m)
	})
}

// ReportHeating sets the Heat relay of ThermostatRunningState (ignored without
// Config.RunningState); safe from any goroutine.
func (s *Server) ReportHeating(on bool) error {
	return s.Env.Run(func() {
		var b tc.RelayStateBitmap
		if on {
			b = tc.RelayStateHeat
		}
		_ = s.SetRunningState(b)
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
		w.Int(t, int64(s.absMin))
	case tc.AttributeAbsMaxHeatSetpointLimit:
		w.Int(t, int64(s.absMax))
	case tc.AttributeOccupiedHeatingSetpoint:
		w.Int(t, int64(s.setpoint))
	case tc.AttributeMinHeatSetpointLimit:
		w.Int(t, int64(s.min))
	case tc.AttributeMaxHeatSetpointLimit:
		w.Int(t, int64(s.max))
	case tc.AttributeControlSequenceOfOperation:
		w.Uint(t, uint64(s.cso))
	case tc.AttributeSystemMode:
		w.Uint(t, uint64(s.mode))
	case tc.AttributeThermostatRunningState:
		w.Uint(t, uint64(s.running))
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
// failed output only reverts the value (CONFORMANCE.md).
func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	switch a := tc.AttributeID(attr); a {
	case tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit:
		v, err := decodeTemperature(r)
		if err != nil {
			return err
		}
		switch a {
		case tc.AttributeOccupiedHeatingSetpoint:
			return s.SetOccupiedHeatingSetpoint(v)
		case tc.AttributeMinHeatSetpointLimit:
			return s.SetMinHeatSetpointLimit(v)
		}
		return s.SetMaxHeatSetpointLimit(v)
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

// Invoke answers SetpointRaiseLower after the output took the new setpoint (endpoint.Env.Command).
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

// raiseLower: Heat and Both move the heating setpoint by Amount × 0.1 °C, clamped to the
// limits; Cool (no COOL feature) and unknown modes are INVALID_COMMAND (ThermostatClusterSetpointsBase.cpp).
func (s *Server) raiseLower(req tc.SetpointRaiseLowerRequest) error {
	switch req.Mode {
	case tc.SetpointRaiseLowerModeHeat, tc.SetpointRaiseLowerModeBoth:
	default:
		return im.InvalidCommand
	}
	v := int32(s.setpoint) + int32(req.Amount)*10
	s.setSetpoint(int16(min(max(v, int32(s.min)), int32(s.max))))
	return nil
}

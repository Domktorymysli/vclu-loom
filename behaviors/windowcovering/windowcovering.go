// Package windowcovering is the Window Covering cluster server (Application Cluster
// Specification 1.6.1, 5.3) with Lift, Tilt and their PositionAware features, without
// AbsolutePosition: the Percent100ths positions, OperationalStatus, Mode with
// ConfigStatus, the motion commands. Elements and conformance are the 1.4.2 data model
// (cluster revision 6), as the rest of the repo; behaviour follows connectedhomeip
// WindowCoveringCluster.cpp (commit 3e201930); matter.js counterpart:
// behaviors/window-covering. CONFORMANCE.md lists the tests.
//
// Positions are in 1/100 %: 0 is fully open, 10000 fully closed (5.3.6, CurrentPositionLiftPercent100ths).
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop
// unless their comment says otherwise.
package windowcovering

import (
	"encoding/binary"
	"fmt"
	"slices"

	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Open and Closed are the ends of a position (Percent100ths).
const (
	Open   uint16 = 0
	Closed uint16 = 10000
)

// Motion is what an axis does, as a field of OperationalStatus (5.3.6).
type Motion uint8

const (
	Stopped Motion = 0
	Opening Motion = 1 // up or open
	Closing Motion = 2 // down or close
)

// Config configures the server. The callbacks run outside the loop, one at a time, with
// the latest value; a command is answered when the callbacks it drove returned.
type Config struct {
	// Features: Lift, Tilt, PositionAwareLift, PositionAwareTilt; 0 is Lift|PositionAwareLift.
	Features wc.Feature
	// Type and EndProductType; absent is Unknown. Type must suit the features (5.3.6, Type).
	Type           dm.Optional[wc.TypeEnum]
	EndProductType dm.Optional[wc.EndProductTypeEnum]
	// Optional attributes: CurrentPosition{Lift,Tilt}Percentage, NumberOfActuations{Lift,Tilt}, SafetyStatus.
	Percentage, Actuations, SafetyStatus bool
	// GoToLift and GoToTilt move an axis to a position (0 open, 10000 closed); without
	// PositionAware only 0 and 10000 are sent. Stop stops every axis.
	GoToLift func(pos uint16) error
	GoToTilt func(pos uint16) error
	Stop     func() error
	// Mode is told about every new Mode (calibration, maintenance), also a calibration
	// left over at start (not on a bridged Env).
	Mode func(wc.ModeBitmap) error
}

// axis is the lift or the tilt state.
type axis struct {
	feature, aware             wc.Feature
	opMask                     wc.OperationalStatusBitmap
	shift                      uint
	currentAttr, targetAttr    wc.AttributeID
	percentAttr, actuationAttr wc.AttributeID
	current, target            dm.Nullable[uint16]
	reported                   Motion // the application's last word on the motion
	actuations                 uint16
	out                        *endpoint.Outlet[dm.Nullable[uint16]]
}

// Server is the Window Covering cluster server.
type Server struct {
	endpoint.Base
	cfg          Config
	info         im.ClusterInfo
	typ          wc.TypeEnum
	product      wc.EndProductTypeEnum
	lift, tilt   axis
	configStatus wc.ConfigStatusBitmap
	opStatus     wc.OperationalStatusBitmap
	mode         wc.ModeBitmap
	safety       wc.SafetyStatusBitmap
	stop         *endpoint.Outlet[struct{}]
	beforeStop   [2]Motion // reported motions when StopMotion was sent: a failed stop restores them
	modeOut      *endpoint.Outlet[wc.ModeBitmap]
}

// New loads the positions, Mode and ConfigStatus from storage. The targets start at the
// stored positions (CHIP: null), as a covering at rest. Invalid features or Type are an error.
func New(env *endpoint.Env, cfg Config) (*Server, error) {
	if cfg.Features == 0 {
		cfg.Features = wc.FeatureLift | wc.FeaturePositionAwareLift
	}
	f := cfg.Features
	switch {
	case f&^(wc.FeatureLift|wc.FeatureTilt|wc.FeaturePositionAwareLift|wc.FeaturePositionAwareTilt) != 0:
		return nil, fmt.Errorf("windowcovering: unsupported features 0x%x", uint32(f))
	case f&(wc.FeatureLift|wc.FeatureTilt) == 0:
		return nil, fmt.Errorf("windowcovering: neither Lift nor Tilt")
	case f&wc.FeaturePositionAwareLift != 0 && f&wc.FeatureLift == 0:
		return nil, fmt.Errorf("windowcovering: PositionAwareLift without Lift")
	case f&wc.FeaturePositionAwareTilt != 0 && f&wc.FeatureTilt == 0:
		return nil, fmt.Errorf("windowcovering: PositionAwareTilt without Tilt")
	}
	s := &Server{Base: endpoint.NewBase(env, wc.ID), cfg: cfg, typ: wc.TypeUnknown, product: wc.EndProductTypeUnknown}
	if v, ok := cfg.Type.Get(); ok {
		s.typ = v
	}
	if v, ok := cfg.EndProductType.Get(); ok {
		s.product = v
	}
	if !validType(f, s.typ) {
		return nil, fmt.Errorf("windowcovering: Type %d does not suit features 0x%x", s.typ, uint32(f))
	}
	s.lift = axis{feature: wc.FeatureLift, aware: wc.FeaturePositionAwareLift, opMask: wc.OperationalStatusLift, shift: 2,
		currentAttr: wc.AttributeCurrentPositionLiftPercent100ths, targetAttr: wc.AttributeTargetPositionLiftPercent100ths,
		percentAttr: wc.AttributeCurrentPositionLiftPercentage, actuationAttr: wc.AttributeNumberOfActuationsLift}
	s.tilt = axis{feature: wc.FeatureTilt, aware: wc.FeaturePositionAwareTilt, opMask: wc.OperationalStatusTilt, shift: 4,
		currentAttr: wc.AttributeCurrentPositionTiltPercent100ths, targetAttr: wc.AttributeTargetPositionTiltPercent100ths,
		percentAttr: wc.AttributeCurrentPositionTiltPercentage, actuationAttr: wc.AttributeNumberOfActuationsTilt}
	s.lift.out = s.axisOutlet(&s.lift, "lift", cfg.GoToLift)
	s.tilt.out = s.axisOutlet(&s.tilt, "tilt", cfg.GoToTilt)
	var stop func(struct{}) error
	if cfg.Stop != nil {
		stop = func(struct{}) error { return cfg.Stop() }
	}
	s.stop = endpoint.NewOutlet(env, "stop", stop)
	s.stop.Confirm(struct{}{})
	s.stop.OnRevert(func(struct{}) { // the motor may still run: show what was reported before the stop
		s.lift.reported, s.tilt.reported = s.beforeStop[0], s.beforeStop[1]
		for _, a := range s.axes() {
			s.revert(a)
		}
	})
	s.modeOut = endpoint.NewOutlet(env, "mode", cfg.Mode)

	s.info = im.ClusterInfo{ID: wc.ID, Revision: wc.Revision, FeatureMap: uint32(f)}
	for _, a := range wc.Attributes {
		if s.hasAttribute(a.ID) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, c := range wc.Commands {
		switch {
		case c.ID <= wc.CommandStopMotion,
			c.ID == wc.CommandGoToLiftPercentage && s.has(wc.FeatureLift),
			c.ID == wc.CommandGoToTiltPercentage && s.has(wc.FeatureTilt):
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	s.start()
	return s, nil
}

// validType: the Type values allowed for the features (5.3.6 Type; CHIP's constructor checks).
func validType(f wc.Feature, t wc.TypeEnum) bool {
	if t == wc.TypeUnknown {
		return true
	}
	lift, tilt := f&wc.FeatureLift != 0, f&wc.FeatureTilt != 0
	switch {
	case lift && tilt:
		return t == wc.TypeTiltBlindLiftAndTilt
	case lift:
		return t <= wc.TypeShutter || t == wc.TypeProjectorScreen
	default:
		return t == wc.TypeShutter || t == wc.TypeTiltBlindTiltOnly
	}
}

func (s *Server) axisOutlet(a *axis, name string, fn func(uint16) error) *endpoint.Outlet[dm.Nullable[uint16]] {
	var out func(dm.Nullable[uint16]) error
	if fn != nil {
		out = func(v dm.Nullable[uint16]) error { x, _ := v.Get(); return fn(x) }
	}
	o := endpoint.NewOutlet(s.Env, name, out)
	o.OnRevert(func(dm.Nullable[uint16]) { s.revert(a) })
	return o
}

func (s *Server) has(f wc.Feature) bool { return s.cfg.Features&f != 0 }

func (s *Server) hasAttribute(id wc.AttributeID) bool {
	switch id {
	case wc.AttributeType, wc.AttributeConfigStatus, wc.AttributeOperationalStatus, wc.AttributeEndProductType, wc.AttributeMode:
		return true
	case wc.AttributeTargetPositionLiftPercent100ths, wc.AttributeCurrentPositionLiftPercent100ths:
		return s.has(wc.FeaturePositionAwareLift)
	case wc.AttributeTargetPositionTiltPercent100ths, wc.AttributeCurrentPositionTiltPercent100ths:
		return s.has(wc.FeaturePositionAwareTilt)
	case wc.AttributeCurrentPositionLiftPercentage:
		return s.cfg.Percentage && s.has(wc.FeaturePositionAwareLift)
	case wc.AttributeCurrentPositionTiltPercentage:
		return s.cfg.Percentage && s.has(wc.FeaturePositionAwareTilt)
	case wc.AttributeNumberOfActuationsLift:
		return s.cfg.Actuations && s.has(wc.FeatureLift)
	case wc.AttributeNumberOfActuationsTilt:
		return s.cfg.Actuations && s.has(wc.FeatureTilt)
	case wc.AttributeSafetyStatus:
		return s.cfg.SafetyStatus
	}
	return false
}

func (s *Server) start() {
	for _, a := range s.axes() {
		if v, ok := s.Load(uint32(a.currentAttr)); ok && len(v) == 2 {
			if x := binary.LittleEndian.Uint16(v); x <= Closed {
				a.current = dm.NonNull(x)
			}
		}
		if v, ok := s.Load(uint32(a.actuationAttr)); ok && len(v) == 2 {
			a.actuations = binary.LittleEndian.Uint16(v)
		}
		a.target = a.current
		a.out.Confirm(a.current)
	}
	if v, ok := s.Load(uint32(wc.AttributeMode)); ok && len(v) == 1 {
		s.mode = wc.ModeBitmap(v[0])
	}
	if v, ok := s.Load(uint32(wc.AttributeConfigStatus)); ok && len(v) == 1 {
		s.configStatus = wc.ConfigStatusBitmap(v[0])
	}
	s.configStatus = s.deriveConfigStatus()
	if s.mode&wc.ModeCalibrationMode != 0 && !s.Env.Bridged {
		s.modeOut.Send(s.mode) // a calibration interrupted by a restart: the device resumes it
	}
}

// axes returns the axes of the features.
func (s *Server) axes() []*axis {
	var out []*axis
	if s.has(wc.FeatureLift) {
		out = append(out, &s.lift)
	}
	if s.has(wc.FeatureTilt) {
		out = append(out, &s.tilt)
	}
	return out
}

// deriveConfigStatus refreshes the bits that follow Mode and the features (5.3.6, ConfigStatus).
func (s *Server) deriveConfigStatus() wc.ConfigStatusBitmap {
	c := s.configStatus &^ (wc.ConfigStatusOperational | wc.ConfigStatusLiftMovementReversed |
		wc.ConfigStatusLiftPositionAware | wc.ConfigStatusTiltPositionAware)
	if s.mode&(wc.ModeMaintenanceMode|wc.ModeCalibrationMode) == 0 {
		c |= wc.ConfigStatusOperational
	}
	if s.mode&wc.ModeMotorDirectionReversed != 0 {
		c |= wc.ConfigStatusLiftMovementReversed
	}
	if s.has(wc.FeaturePositionAwareLift) {
		c |= wc.ConfigStatusLiftPositionAware
	}
	if s.has(wc.FeaturePositionAwareTilt) {
		c |= wc.ConfigStatusTiltPositionAware
	}
	return c
}

// Type returns the Type attribute.
func (s *Server) Type() wc.TypeEnum { return s.typ }

// EndProductType returns the EndProductType attribute.
func (s *Server) EndProductType() wc.EndProductTypeEnum { return s.product }

// ConfigStatus returns the ConfigStatus attribute.
func (s *Server) ConfigStatus() wc.ConfigStatusBitmap { return s.configStatus }

// OperationalStatus returns the OperationalStatus attribute.
func (s *Server) OperationalStatus() wc.OperationalStatusBitmap { return s.opStatus }

// Mode returns the Mode attribute.
func (s *Server) Mode() wc.ModeBitmap { return s.mode }

// SafetyStatus returns the SafetyStatus attribute.
func (s *Server) SafetyStatus() wc.SafetyStatusBitmap { return s.safety }

// CurrentLift returns CurrentPositionLiftPercent100ths.
func (s *Server) CurrentLift() dm.Nullable[uint16] { return s.lift.current }

// CurrentTilt returns CurrentPositionTiltPercent100ths.
func (s *Server) CurrentTilt() dm.Nullable[uint16] { return s.tilt.current }

// TargetLift returns TargetPositionLiftPercent100ths.
func (s *Server) TargetLift() dm.Nullable[uint16] { return s.lift.target }

// TargetTilt returns TargetPositionTiltPercent100ths.
func (s *Server) TargetTilt() dm.Nullable[uint16] { return s.tilt.target }

// NumberOfActuationsLift returns the NumberOfActuationsLift attribute.
func (s *Server) NumberOfActuationsLift() uint16 { return s.lift.actuations }

// NumberOfActuationsTilt returns the NumberOfActuationsTilt attribute.
func (s *Server) NumberOfActuationsTilt() uint16 { return s.tilt.actuations }

// SetNumberOfActuationsLift sets and persists NumberOfActuationsLift.
func (s *Server) SetNumberOfActuationsLift(v uint16) { s.setActuations(&s.lift, v) }

// SetNumberOfActuationsTilt sets and persists NumberOfActuationsTilt.
func (s *Server) SetNumberOfActuationsTilt(v uint16) { s.setActuations(&s.tilt, v) }

func (s *Server) setActuations(a *axis, v uint16) {
	if a.actuations == v {
		return
	}
	a.actuations = v
	s.Notify(uint32(a.actuationAttr), false)
	s.SaveLogged(uint32(a.actuationAttr), binary.LittleEndian.AppendUint16(nil, v))
}

// SetSafetyStatus sets SafetyStatus.
func (s *Server) SetSafetyStatus(v wc.SafetyStatusBitmap) {
	if s.safety != v {
		s.safety = v
		s.Notify(uint32(wc.AttributeSafetyStatus), false)
	}
}

// SetMode sets and persists Mode (Maintenance clears Calibration), derives ConfigStatus
// and tells Config.Mode.
func (s *Server) SetMode(m wc.ModeBitmap) {
	if m&wc.ModeMaintenanceMode != 0 {
		m &^= wc.ModeCalibrationMode
	}
	if m == s.mode {
		return
	}
	s.mode = m
	s.Notify(uint32(wc.AttributeMode), false)
	s.SaveLogged(uint32(wc.AttributeMode), []byte{byte(m)})
	if c := s.deriveConfigStatus(); c != s.configStatus {
		s.configStatus = c
		s.Notify(uint32(wc.AttributeConfigStatus), false)
		s.SaveLogged(uint32(wc.AttributeConfigStatus), []byte{byte(c)})
	}
	s.modeOut.Send(m)
}

// SetCurrentLift sets CurrentPositionLiftPercent100ths as CHIP's setter: the lift
// stops moving when it reaches the target.
func (s *Server) SetCurrentLift(v dm.Nullable[uint16]) { s.setCurrent(&s.lift, v) }

// SetCurrentTilt is SetCurrentLift for the tilt.
func (s *Server) SetCurrentTilt(v dm.Nullable[uint16]) { s.setCurrent(&s.tilt, v) }

func percent(v dm.Nullable[uint16]) dm.Nullable[uint8] {
	if x, ok := v.Get(); ok {
		return dm.NonNull(uint8(x / 100))
	}
	return dm.Null[uint8]()
}

// setCurrent sets the position of a position-aware axis (without PositionAware the
// attributes do not exist).
func (s *Server) setCurrent(a *axis, v dm.Nullable[uint16]) {
	if v == a.current || !s.has(a.aware) {
		return
	}
	before := percent(a.current)
	a.current = v
	s.Notify(uint32(a.currentAttr), false)
	if s.hasAttribute(a.percentAttr) && percent(v) != before {
		s.Notify(uint32(a.percentAttr), false)
	}
	if s.motion(a) != Stopped && a.current == a.target {
		s.setMotion(a, Stopped)
		a.reported = Stopped // arrived
	}
	b := []byte{0xFF, 0xFF}
	if x, ok := v.Get(); ok {
		b = binary.LittleEndian.AppendUint16(nil, x)
	}
	if s.motion(a) != Stopped {
		s.SaveLater(uint32(a.currentAttr), b) // a moving covering reports often
	} else {
		s.SaveLogged(uint32(a.currentAttr), b)
	}
}

func (s *Server) motion(a *axis) Motion { return Motion((s.opStatus & a.opMask) >> a.shift) }

// setMotion sets an axis field of OperationalStatus and the global field (lift's when it moves, else tilt's).
func (s *Server) setMotion(a *axis, m Motion) {
	st := s.opStatus&^a.opMask | wc.OperationalStatusBitmap(m)<<a.shift&a.opMask
	g := st & wc.OperationalStatusLift >> 2
	if g == 0 {
		g = st & wc.OperationalStatusTilt >> 4
	}
	st = st&^wc.OperationalStatusGlobal | g
	if st != s.opStatus {
		s.opStatus = st
		s.Notify(uint32(wc.AttributeOperationalStatus), false)
	}
}

func (s *Server) setTarget(a *axis, v dm.Nullable[uint16]) {
	if v != a.target && s.has(a.aware) {
		a.target = v
		s.Notify(uint32(a.targetAttr), false)
	}
}

// commandTarget sets a target as CHIP's SetTargetPosition*: the axis moves towards it.
func (s *Server) commandTarget(a *axis, v dm.Nullable[uint16]) {
	s.setTarget(a, v)
	m := Stopped
	if t, ok := a.target.Get(); ok {
		if c, ok := a.current.Get(); ok && c != t {
			m = Opening
			if c < t {
				m = Closing
			}
		}
	}
	s.setMotion(a, m)
}

// ReportLift sets the lift position the application observed (0 open, 10000 closed);
// safe from any goroutine. When the lift is not moving afterwards (it reached the
// target, or the application reported it stopped) the target follows it. Ignored
// without PositionAwareLift.
func (s *Server) ReportLift(pos uint16) error { return s.report(&s.lift, pos) }

// ReportTilt is ReportLift for the tilt.
func (s *Server) ReportTilt(pos uint16) error { return s.report(&s.tilt, pos) }

func (s *Server) report(a *axis, pos uint16) error {
	if pos > Closed {
		return fmt.Errorf("windowcovering: position %d over %d", pos, Closed)
	}
	return s.Env.Run(func() {
		if !s.has(a.aware) {
			return
		}
		s.setCurrent(a, dm.NonNull(pos))
		if s.motion(a) == Stopped && !a.out.Pending() {
			s.settle(a)
		}
	})
}

// settle makes the target the current position of an axis at rest.
func (s *Server) settle(a *axis) { s.setTarget(a, a.current) }

// revert shows an axis whose command failed as the application last reported it: the
// target is the current position, the motion the last reported one (Stopped by default).
func (s *Server) revert(a *axis) {
	s.settle(a)
	s.setMotion(a, a.reported)
}

// ReportLiftMotion sets what the lift motor does, as the application sees it (a wall
// switch counts); safe from any goroutine. Stopped makes the target the current position;
// Opening or Closing without a command towards it sets the target to the end it moves to.
// While a lift command waits for GoToLift the report only takes effect after it (a
// stale report must not replace the command's target).
func (s *Server) ReportLiftMotion(m Motion) error { return s.reportMotion(&s.lift, m) }

// ReportTiltMotion is ReportLiftMotion for the tilt.
func (s *Server) ReportTiltMotion(m Motion) error { return s.reportMotion(&s.tilt, m) }

// ReportMotion is ReportLiftMotion and ReportTiltMotion together; the tilt is ignored
// without the Tilt feature.
func (s *Server) ReportMotion(lift, tilt Motion) error {
	if err := s.reportMotion(&s.lift, lift); err != nil {
		return err
	}
	return s.reportMotion(&s.tilt, tilt)
}

func (s *Server) reportMotion(a *axis, m Motion) error {
	if m > Closing {
		return fmt.Errorf("windowcovering: motion %d", m)
	}
	return s.Env.Run(func() {
		if !s.has(a.feature) {
			return
		}
		a.reported = m
		if a.out.Pending() {
			return
		}
		s.setMotion(a, m)
		if m == Stopped {
			s.settle(a)
			s.Flush()
			return
		}
		t, tok := a.target.Get()
		c, cok := a.current.Get()
		switch {
		case m == Opening && (!tok || cok && t >= c && t != Open):
			s.setTarget(a, dm.NonNull(Open))
		case m == Closing && (!tok || cok && t <= c && t != Closed):
			s.setTarget(a, dm.NonNull(Closed))
		}
	})
}

// Stop flushes the positions; the endpoint is going away.
func (s *Server) Stop() { s.Flush() }

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	id := wc.AttributeID(attr)
	if !s.hasAttribute(id) {
		return im.UnsupportedAttribute
	}
	switch id {
	case wc.AttributeType:
		w.Uint(t, uint64(s.typ))
	case wc.AttributeEndProductType:
		w.Uint(t, uint64(s.product))
	case wc.AttributeConfigStatus:
		w.Uint(t, uint64(s.configStatus))
	case wc.AttributeOperationalStatus:
		w.Uint(t, uint64(s.opStatus))
	case wc.AttributeMode:
		w.Uint(t, uint64(s.mode))
	case wc.AttributeSafetyStatus:
		w.Uint(t, uint64(s.safety))
	case wc.AttributeCurrentPositionLiftPercent100ths:
		endpoint.PutNullable16(w, t, s.lift.current)
	case wc.AttributeCurrentPositionTiltPercent100ths:
		endpoint.PutNullable16(w, t, s.tilt.current)
	case wc.AttributeTargetPositionLiftPercent100ths:
		endpoint.PutNullable16(w, t, s.lift.target)
	case wc.AttributeTargetPositionTiltPercent100ths:
		endpoint.PutNullable16(w, t, s.tilt.target)
	case wc.AttributeCurrentPositionLiftPercentage:
		endpoint.PutNullable8(w, t, percent(s.lift.current))
	case wc.AttributeCurrentPositionTiltPercentage:
		endpoint.PutNullable8(w, t, percent(s.tilt.current))
	case wc.AttributeNumberOfActuationsLift:
		w.Uint(t, uint64(s.lift.actuations))
	case wc.AttributeNumberOfActuationsTilt:
		w.Uint(t, uint64(s.tilt.actuations))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

// Write takes Mode; bits above the low nibble are a CONSTRAINT_ERROR (CHIP).
func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if wc.AttributeID(attr) != wc.AttributeMode {
		return im.UnsupportedWrite
	}
	v, err := endpoint.DecodeUint(r, 0x0F)
	if err != nil {
		return err
	}
	s.SetMode(wc.ModeBitmap(v))
	return nil
}

// Invoke answers after the motors' callbacks returned (endpoint.Env.Command).
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	return s.Env.Command(ctx, func() (im.Response, error) { return im.Response{}, s.invoke(cmd, r) })
}

func (s *Server) invoke(cmd uint32, r *tlv.Reader) error {
	if !slices.ContainsFunc(s.info.Accepted, func(c im.CommandInfo) bool { return c.ID == cmd }) {
		return im.UnsupportedCommand
	}
	switch wc.CommandID(cmd) {
	case wc.CommandUpOrOpen:
		return s.moveAll(Open)
	case wc.CommandDownOrClose:
		return s.moveAll(Closed)
	case wc.CommandStopMotion:
		if err := s.locked(); err != nil {
			return err
		}
		s.beforeStop = [2]Motion{s.lift.reported, s.tilt.reported}
		s.stop.Send(struct{}{})
		for _, a := range s.axes() {
			s.settle(a)
			s.setMotion(a, Stopped) // also without PositionAware (matter.js handleStopMovement)
			a.reported = Stopped
		}
		return nil
	case wc.CommandGoToLiftPercentage:
		var q wc.GoToLiftPercentageRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.goTo(&s.lift, uint16(q.LiftPercent100thsValue))
	case wc.CommandGoToTiltPercentage:
		var q wc.GoToTiltPercentageRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return err
		}
		return s.goTo(&s.tilt, uint16(q.TiltPercent100thsValue))
	}
	return im.UnsupportedCommand
}

// locked is CHIP's GetMotionLockStatus: BUSY in maintenance, FAILURE in calibration.
func (s *Server) locked() error {
	if s.configStatus&wc.ConfigStatusOperational != 0 {
		return nil
	}
	switch {
	case s.mode&wc.ModeMaintenanceMode != 0:
		return im.Busy
	case s.mode&wc.ModeCalibrationMode != 0:
		return im.Failure
	}
	return nil
}

// moveAll is UpOrOpen (Open) and DownOrClose (Closed).
func (s *Server) moveAll(pos uint16) error {
	if err := s.locked(); err != nil {
		return err
	}
	for _, a := range s.axes() {
		if s.has(a.aware) {
			s.commandTarget(a, dm.NonNull(pos))
		}
	}
	for _, a := range s.axes() {
		a.out.Send(dm.NonNull(pos))
	}
	return nil
}

func (s *Server) goTo(a *axis, pos uint16) error {
	if err := s.locked(); err != nil {
		return err
	}
	if !s.has(a.aware) {
		if pos == 0 {
			return s.moveAll(Open)
		}
		return s.moveAll(Closed)
	}
	if pos > Closed {
		return im.ConstraintError
	}
	s.commandTarget(a, dm.NonNull(pos))
	a.out.Send(dm.NonNull(pos))
	return nil
}

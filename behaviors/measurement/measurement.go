// Package measurement is the Temperature Measurement (Application Cluster
// Specification 1.6.1, 2.3), Illuminance Measurement (2.2) and Relative Humidity
// Measurement (2.6) cluster servers: MeasuredValue, MinMeasuredValue, MaxMeasuredValue,
// the optional Tolerance and (illuminance) LightSensorType. Behaviour follows
// connectedhomeip TemperatureMeasurementCluster.cpp, IlluminanceMeasurementCluster.cpp and
// RelativeHumidityMeasurementCluster.cpp (commit 3e201930); CONFORMANCE.md lists the tests.
//
// Methods run on the node loop unless their comment says otherwise.
package measurement

import (
	"fmt"

	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	rh "github.com/Domktorymysli/vclu-loom/clusters/relativehumiditymeasurement"
	tm "github.com/Domktorymysli/vclu-loom/clusters/temperaturemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Limits of the attributes (2.3.5, 2.6.5; CHIP kMinMeasuredValueRange and friends).
const (
	MinTemperature    = -27315 // MinMeasuredValue lower bound (absolute zero, 0.01 °C)
	MaxMinTemperature = 32766  // MinMeasuredValue upper bound
	MaxMinHumidity    = 9999   // MinMeasuredValue upper bound (0.01 %)
	MaxHumidity       = 10000
	MinMinIlluminance = 1 // MinMeasuredValue bounds of illuminance (2.2.5.2)
	MaxMinIlluminance = 0xFFFD
	MaxIlluminance    = 0xFFFE // MaxMeasuredValue and MeasuredValue upper bound (2.2.5.1, 2.2.5.3)
	MaxTolerance      = 2048
)

// Config configures a server. Nulls mean unknown; Tolerance is served when set.
type Config struct {
	Min, Max  dm.Nullable[int32]
	Tolerance dm.Optional[uint16]
	// LightSensorType of an illuminance server, served when present (null: unknown).
	LightSensorType dm.Optional[dm.Nullable[il.LightSensorTypeEnum]]
}

// Server is a measurement cluster server; values are in the cluster's units
// (0.01 °C for temperature, 0.01 % for humidity).
type Server struct {
	endpoint.Base
	kind     kind
	info     im.ClusterInfo
	value    dm.Nullable[int32]
	min, max dm.Nullable[int32]
	tol      dm.Optional[uint16]
	lst      dm.Optional[dm.Nullable[il.LightSensorTypeEnum]]
}

type kind struct {
	cluster  uint32
	revision uint16
	signed   bool
	zero     bool // MeasuredValue 0 is always valid (illuminance: too low to measure)
	// bounds of MinMeasuredValue and of MaxMeasuredValue / MeasuredValue
	minLo, minHi, hi int32
}

var (
	temperature = kind{cluster: tm.ID, revision: tm.Revision, signed: true, minLo: MinTemperature, minHi: MaxMinTemperature, hi: 32767}
	humidity    = kind{cluster: rh.ID, revision: rh.Revision, minLo: 0, minHi: MaxMinHumidity, hi: MaxHumidity}
	illuminance = kind{cluster: il.ID, revision: il.Revision, zero: true, minLo: MinMinIlluminance, minHi: MaxMinIlluminance, hi: MaxIlluminance}
)

// NewTemperature returns a Temperature Measurement server; an invalid range is an error.
func NewTemperature(env *endpoint.Env, cfg Config) (*Server, error) {
	return newServer(env, temperature, cfg)
}

// NewHumidity returns a Relative Humidity Measurement server; an invalid range is an error.
func NewHumidity(env *endpoint.Env, cfg Config) (*Server, error) {
	return newServer(env, humidity, cfg)
}

// NewIlluminance returns an Illuminance Measurement server; an invalid range is an error.
// Values are 10000*log10(lux)+1 (LuxValue converts), 0 is too low to measure.
func NewIlluminance(env *endpoint.Env, cfg Config) (*Server, error) {
	return newServer(env, illuminance, cfg)
}

func newServer(env *endpoint.Env, k kind, cfg Config) (*Server, error) {
	s := &Server{Base: endpoint.NewBase(env, k.cluster), kind: k, tol: cfg.Tolerance, lst: cfg.LightSensorType}
	if cfg.LightSensorType.Present() && k.cluster != il.ID {
		return nil, fmt.Errorf("measurement: LightSensorType is an Illuminance Measurement attribute")
	}
	if v, ok := cfg.LightSensorType.Get(); ok {
		if x, set := v.Get(); set && x > il.LightSensorTypeCMOS {
			return nil, fmt.Errorf("measurement: LightSensorType %d", x)
		}
	}
	if t, ok := cfg.Tolerance.Get(); ok && t > MaxTolerance {
		return nil, fmt.Errorf("measurement: Tolerance %d over %d", t, MaxTolerance)
	}
	if err := s.SetRange(cfg.Min, cfg.Max); err != nil {
		return nil, fmt.Errorf("measurement: range %v..%v: %w", cfg.Min, cfg.Max, err)
	}
	s.info = im.ClusterInfo{ID: k.cluster, Revision: k.revision}
	add := func(id uint32, typ, access, quality string) {
		if (id != attrTolerance || s.tol.Present()) && (id != attrLightSensorType || s.lst.Present()) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(id, typ, access, quality))
		}
	}
	switch k.cluster {
	case tm.ID:
		for _, a := range tm.Attributes {
			add(uint32(a.ID), a.Type, a.Access, a.Quality)
		}
	case il.ID:
		for _, a := range il.Attributes {
			add(uint32(a.ID), a.Type, a.Access, a.Quality)
		}
	default:
		for _, a := range rh.Attributes {
			add(uint32(a.ID), a.Type, a.Access, a.Quality)
		}
	}
	return s, nil
}

// The attribute IDs are the same in the three clusters; LightSensorType is illuminance only.
const (
	attrMeasured        = uint32(tm.AttributeMeasuredValue)
	attrMin             = uint32(tm.AttributeMinMeasuredValue)
	attrMax             = uint32(tm.AttributeMaxMeasuredValue)
	attrTolerance       = uint32(tm.AttributeTolerance)
	attrLightSensorType = uint32(il.AttributeLightSensorType)
)

// MeasuredValue returns the MeasuredValue attribute.
func (s *Server) MeasuredValue() dm.Nullable[int32] { return s.value }

// MinMeasuredValue and MaxMeasuredValue return the range.
func (s *Server) MinMeasuredValue() dm.Nullable[int32] { return s.min }
func (s *Server) MaxMeasuredValue() dm.Nullable[int32] { return s.max }

// SetMeasuredValue sets MeasuredValue; outside the range (or above the cluster's
// maximum) it is CONSTRAINT_ERROR (CHIP SetMeasuredValue). Null is always accepted,
// and an illuminance of 0 (too low to measure) too.
func (s *Server) SetMeasuredValue(v dm.Nullable[int32]) error {
	if x, ok := v.Get(); ok && (!s.kind.zero || x != 0) {
		if !s.kind.signed && (x < 0 || x > s.kind.hi) {
			return im.ConstraintError
		}
		if s.kind.signed && (x < -32768 || x > 32767) {
			return im.ConstraintError
		}
		if lo, ok := s.min.Get(); ok && x < lo {
			return im.ConstraintError
		}
		if hi, ok := s.max.Get(); ok && x > hi {
			return im.ConstraintError
		}
	}
	if v != s.value {
		s.value = v
		s.Notify(attrMeasured, false)
	}
	return nil
}

// SetRange sets MinMeasuredValue and MaxMeasuredValue (CHIP SetMeasuredValueRange):
// Min within its bounds, Max at least Min+1 and at most the type's maximum.
func (s *Server) SetRange(lo, hi dm.Nullable[int32]) error {
	if l, ok := lo.Get(); ok {
		if l < s.kind.minLo || l > s.kind.minHi {
			return im.ConstraintError
		}
		if h, ok := hi.Get(); ok && h < l+1 {
			return im.ConstraintError
		}
	}
	if h, ok := hi.Get(); ok && (h > s.kind.hi || h < s.kind.minLo+1) {
		return im.ConstraintError
	}
	if lo != s.min {
		s.min = lo
		s.Notify(attrMin, false)
	}
	if hi != s.max {
		s.max = hi
		s.Notify(attrMax, false)
	}
	return nil
}

// Report sets MeasuredValue from the application; safe from any goroutine. A value
// out of range is logged and dropped.
func (s *Server) Report(v int32) error { return s.report(dm.NonNull(v)) }

// ReportUnknown sets MeasuredValue to null (the sensor gave no reading); safe from any goroutine.
func (s *Server) ReportUnknown() error { return s.report(dm.Null[int32]()) }

func (s *Server) report(v dm.Nullable[int32]) error {
	return s.Env.Run(func() {
		if err := s.SetMeasuredValue(v); err != nil {
			s.Env.Log("endpoint %d: cluster 0x%04X MeasuredValue %v: %v", s.Env.Endpoint, s.kind.cluster, v, err)
		}
	})
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	put := func(v dm.Nullable[int32]) {
		switch x, ok := v.Get(); {
		case !ok:
			w.Null(t)
		case s.kind.signed:
			w.Int(t, int64(x))
		default:
			w.Uint(t, uint64(x))
		}
	}
	switch attr {
	case attrMeasured:
		put(s.value)
	case attrMin:
		put(s.min)
	case attrMax:
		put(s.max)
	case attrTolerance:
		t2, ok := s.tol.Get()
		if !ok {
			return im.UnsupportedAttribute
		}
		w.Uint(t, uint64(t2))
	case attrLightSensorType:
		v, ok := s.lst.Get()
		if !ok {
			return im.UnsupportedAttribute
		}
		endpoint.PutNullable8(w, t, v)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

func (s *Server) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

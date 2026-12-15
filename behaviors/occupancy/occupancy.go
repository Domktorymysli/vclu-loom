// Package occupancy is the Occupancy Sensing cluster server (Application Cluster
// Specification 1.6.1, 2.7) without HoldTime: Occupancy, the deprecated but mandatory
// OccupancySensorType and OccupancySensorTypeBitmap derived from the features, and the
// OccupancyChanged event. Behaviour follows connectedhomeip OccupancySensingCluster.cpp
// (commit 3e201930); CONFORMANCE.md lists the tests.
//
// Methods run on the node loop unless their comment says otherwise.
package occupancy

import (
	occ "github.com/Domktorymysli/vclu-loom/clusters/occupancysensing"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Config configures the server.
type Config struct {
	// Features are the sensing modalities (FeatureMap, at least one: O.a+); 0 means PIR.
	Features occ.Feature
}

// Server is the Occupancy Sensing cluster server.
type Server struct {
	endpoint.Base
	cfg      Config
	info     im.ClusterInfo
	occupied bool
}

// New returns the server, unoccupied.
func New(env *endpoint.Env, cfg Config) *Server {
	if cfg.Features == 0 {
		cfg.Features = occ.FeaturePassiveInfrared
	}
	s := &Server{Base: endpoint.NewBase(env, occ.ID), cfg: cfg}
	s.info = im.ClusterInfo{ID: occ.ID, Revision: occ.Revision, FeatureMap: uint32(cfg.Features)}
	for _, a := range occ.Attributes {
		if a.ID <= occ.AttributeOccupancySensorTypeBitmap {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	s.info.Events = []im.EventInfo{{ID: uint32(occ.EventOccupancyChanged)}}
	return s
}

// SensorTypeBitmap is OccupancySensorTypeBitmap for the features (2.7.6.3 table; CHIP FeaturesToOccupancySensorTypeBitmap).
func SensorTypeBitmap(f occ.Feature) occ.OccupancySensorTypeBitmap {
	var b occ.OccupancySensorTypeBitmap
	if f&occ.FeaturePassiveInfrared != 0 {
		b |= occ.OccupancySensorTypeBitmapPIR
	}
	if f&occ.FeatureUltrasonic != 0 {
		b |= occ.OccupancySensorTypeBitmapUltrasonic
	}
	if f&occ.FeaturePhysicalContact != 0 {
		b |= occ.OccupancySensorTypeBitmapPhysicalContact
	}
	return b
}

// SensorType is OccupancySensorType for the features (the same table; CHIP FeaturesToOccupancySensorType).
func SensorType(f occ.Feature) occ.OccupancySensorTypeEnum {
	pir, us := f&occ.FeaturePassiveInfrared != 0, f&occ.FeatureUltrasonic != 0
	switch {
	case pir && us:
		return occ.OccupancySensorTypePIRAndUltrasonic
	case us:
		return occ.OccupancySensorTypeUltrasonic
	case pir:
		return occ.OccupancySensorTypePIR
	case f&occ.FeaturePhysicalContact != 0:
		return occ.OccupancySensorTypePhysicalContact
	}
	return occ.OccupancySensorTypePIR
}

// Occupied reports the Occupancy attribute.
func (s *Server) Occupied() bool { return s.occupied }

// SetOccupancy changes Occupancy and logs OccupancyChanged (CHIP SetOccupancy).
func (s *Server) SetOccupancy(occupied bool) {
	if occupied == s.occupied {
		return
	}
	s.occupied = occupied
	s.Notify(uint32(occ.AttributeOccupancy), false)
	s.LogEvent(uint32(occ.EventOccupancyChanged), &occ.OccupancyChangedEvent{Occupancy: s.bitmap()})
}

func (s *Server) bitmap() occ.OccupancyBitmap {
	if s.occupied {
		return occ.OccupancyOccupied
	}
	return 0
}

// Report sets Occupancy from the application; safe from any goroutine.
func (s *Server) Report(occupied bool) error { return s.Env.Run(func() { s.SetOccupancy(occupied) }) }

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch occ.AttributeID(attr) {
	case occ.AttributeOccupancy:
		w.Uint(t, uint64(s.bitmap()))
	case occ.AttributeOccupancySensorType:
		w.Uint(t, uint64(SensorType(s.cfg.Features)))
	case occ.AttributeOccupancySensorTypeBitmap:
		w.Uint(t, uint64(SensorTypeBitmap(s.cfg.Features)))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

func (s *Server) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

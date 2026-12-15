// Package bridgedinfo is the Bridged Device Basic Information cluster server (Matter
// Core Specification 1.6.1, 9.13) for a bridged device: UniqueID, NodeLabel (persisted,
// writable), Reachable with the ReachableChanged event, and optional VendorName,
// ProductName and SerialNumber. Behaviour follows connectedhomeip
// BridgedDeviceBasicInformationCluster.cpp (commit 3e201930); CONFORMANCE.md lists the tests.
//
// Methods run on the node loop unless their comment says otherwise.
package bridgedinfo

import (
	"errors"
	"fmt"

	brbinfo "github.com/Domktorymysli/vclu-loom/clusters/bridgeddevicebasicinformation"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// MaxString bounds UniqueID, NodeLabel and the other strings (11.1.5, max 32).
const MaxString = 32

// Config configures the server. Empty optional strings leave their attribute out (9.13.5.1).
type Config struct {
	UniqueID     string // required (9.13.5.3)
	NodeLabel    string // initial label, used when none is stored
	VendorName   string
	ProductName  string
	SerialNumber string
	Unreachable  bool // start with Reachable false
	// OnNodeLabel is told about a NodeLabel written by a controller, outside the loop.
	OnNodeLabel func(label string) error
}

// Server is the Bridged Device Basic Information cluster server.
type Server struct {
	endpoint.Base
	cfg       Config
	info      im.ClusterInfo
	label     string
	reachable bool
	out       *endpoint.Outlet[string]
}

// New loads the stored NodeLabel; without one it stores cfg.NodeLabel (CHIP Startup).
func New(env *endpoint.Env, cfg Config) (*Server, error) {
	for _, s := range []string{cfg.UniqueID, cfg.NodeLabel, cfg.VendorName, cfg.ProductName, cfg.SerialNumber} {
		if len(s) > MaxString {
			return nil, fmt.Errorf("bridgedinfo: %q longer than %d bytes", s, MaxString)
		}
	}
	if cfg.UniqueID == "" {
		return nil, errors.New("bridgedinfo: UniqueID is required")
	}
	s := &Server{Base: endpoint.NewBase(env, brbinfo.ID), cfg: cfg, label: cfg.NodeLabel, reachable: !cfg.Unreachable}
	s.out = endpoint.NewOutlet(env, "node label", cfg.OnNodeLabel)
	s.info = im.ClusterInfo{ID: brbinfo.ID, Revision: brbinfo.Revision}
	for _, a := range brbinfo.Attributes {
		if s.has(a.ID) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, e := range brbinfo.Events {
		if e.ID == brbinfo.EventReachableChanged {
			s.info.Events = append(s.info.Events, im.EventInfo{ID: uint32(e.ID)})
		}
	}
	if v, ok := s.Load(uint32(brbinfo.AttributeNodeLabel)); ok && len(v) <= MaxString {
		s.label = string(v)
	} else {
		s.SaveLogged(uint32(brbinfo.AttributeNodeLabel), []byte(s.label))
	}
	return s, nil
}

func (s *Server) has(id brbinfo.AttributeID) bool {
	switch id {
	case brbinfo.AttributeNodeLabel, brbinfo.AttributeReachable, brbinfo.AttributeUniqueID:
		return true
	case brbinfo.AttributeVendorName:
		return s.cfg.VendorName != ""
	case brbinfo.AttributeProductName:
		return s.cfg.ProductName != ""
	case brbinfo.AttributeSerialNumber:
		return s.cfg.SerialNumber != ""
	}
	return false
}

// NodeLabel returns the NodeLabel attribute.
func (s *Server) NodeLabel() string { return s.label }

// Reachable returns the Reachable attribute.
func (s *Server) Reachable() bool { return s.reachable }

// UniqueID returns the UniqueID attribute.
func (s *Server) UniqueID() string { return s.cfg.UniqueID }

// SetNodeLabel changes and persists NodeLabel; an unchanged label is a no-op (CHIP
// kWriteSuccessNoOp), a label over 32 bytes CONSTRAINT_ERROR.
func (s *Server) SetNodeLabel(label string) error {
	if len(label) > MaxString {
		return im.ConstraintError
	}
	if label == s.label {
		return nil
	}
	if err := s.Save(uint32(brbinfo.AttributeNodeLabel), []byte(label)); err != nil {
		return im.Failure
	}
	s.label = label
	s.Notify(uint32(brbinfo.AttributeNodeLabel), false)
	return nil
}

// SetReachable changes Reachable and logs ReachableChanged (9.13.7.2); no change, no event.
func (s *Server) SetReachable(reachable bool) {
	if s.reachable == reachable {
		return
	}
	s.reachable = reachable
	s.Notify(uint32(brbinfo.AttributeReachable), false)
	s.LogEvent(uint32(brbinfo.EventReachableChanged), &brbinfo.ReachableChangedEvent{ReachableNewValue: reachable})
}

// Report sets Reachable as the application sees it; safe from any goroutine.
func (s *Server) Report(reachable bool) error { return s.Env.Run(func() { s.SetReachable(reachable) }) }

// Rename sets NodeLabel from the application; safe from any goroutine. A label
// over 32 bytes is refused here, other failures are logged.
func (s *Server) Rename(label string) error {
	if len(label) > MaxString {
		return im.ConstraintError
	}
	return s.Env.Run(func() {
		if err := s.SetNodeLabel(label); err != nil {
			s.Env.Log("endpoint %d: NodeLabel: %v", s.Env.Endpoint, err)
		}
	})
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	id := brbinfo.AttributeID(attr)
	if !s.has(id) {
		return im.UnsupportedAttribute
	}
	switch id {
	case brbinfo.AttributeNodeLabel:
		w.String(t, s.label)
	case brbinfo.AttributeReachable:
		w.Bool(t, s.reachable)
	case brbinfo.AttributeUniqueID:
		w.String(t, s.cfg.UniqueID)
	case brbinfo.AttributeVendorName:
		w.String(t, s.cfg.VendorName)
	case brbinfo.AttributeProductName:
		w.String(t, s.cfg.ProductName)
	case brbinfo.AttributeSerialNumber:
		w.String(t, s.cfg.SerialNumber)
	}
	return w.Err()
}

func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if brbinfo.AttributeID(attr) != brbinfo.AttributeNodeLabel {
		return im.UnsupportedWrite
	}
	if r.Kind() != tlv.KindString {
		return im.InvalidDataType
	}
	v, err := r.String()
	if err != nil {
		return im.InvalidDataType
	}
	old := s.label
	if err := s.SetNodeLabel(v); err != nil {
		return err
	}
	if v != old {
		s.out.Send(v)
	}
	return nil
}

func (s *Server) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

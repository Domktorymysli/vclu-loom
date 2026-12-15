// Package booleanstate is the Boolean State cluster server (Application Cluster
// Specification 1.6.1, 1.7): StateValue and the StateChange event. Behaviour follows
// connectedhomeip BooleanStateCluster.cpp (commit 3e201930); CONFORMANCE.md lists the tests.
//
// Methods run on the node loop unless their comment says otherwise.
package booleanstate

import (
	bs "github.com/Domktorymysli/vclu-loom/clusters/booleanstate"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Config configures the server.
type Config struct {
	State bool // StateValue at start (volatile)
}

// Server is the Boolean State cluster server.
type Server struct {
	endpoint.Base
	cfg   Config
	info  im.ClusterInfo
	state bool
}

// New returns the server.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, bs.ID), cfg: cfg, state: cfg.State}
	s.info = im.ClusterInfo{ID: bs.ID, Revision: bs.Revision}
	for _, a := range bs.Attributes {
		s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	s.info.Events = []im.EventInfo{{ID: uint32(bs.EventStateChange)}}
	return s
}

// StateValue returns the StateValue attribute.
func (s *Server) StateValue() bool { return s.state }

// SetStateValue changes StateValue and logs StateChange; it returns the event number,
// and false when nothing changed or no event was logged (CHIP SetStateValue).
func (s *Server) SetStateValue(v bool) (uint64, bool) {
	if v == s.state {
		return 0, false
	}
	s.state = v
	s.Notify(uint32(bs.AttributeStateValue), false)
	return s.LogEvent(uint32(bs.EventStateChange), &bs.StateChangeEvent{StateValue: v})
}

// Report sets StateValue from the application; safe from any goroutine.
func (s *Server) Report(v bool) error { return s.Env.Run(func() { s.SetStateValue(v) }) }

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	if bs.AttributeID(attr) != bs.AttributeStateValue {
		return im.UnsupportedAttribute
	}
	w.Bool(t, s.state)
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

func (s *Server) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

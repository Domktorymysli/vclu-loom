// Package identify is the Identify cluster server (Application Cluster
// Specification 1.6.1, 1.2): IdentifyTime counting down each second, IdentifyType,
// Identify and TriggerEffect. Behaviour follows connectedhomeip IdentifyCluster.cpp
// (commit 3e201930); matter.js counterpart: behaviors/identify. CONFORMANCE.md
// lists the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop.
package identify

import (
	"time"

	"github.com/Domktorymysli/vclu-loom/clusters/identify"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Effect is a TriggerEffect request.
type Effect struct {
	ID      identify.EffectIdentifierEnum
	Variant identify.EffectVariantEnum
}

// Config configures the server.
type Config struct {
	Type identify.IdentifyTypeEnum
	// Output is told when identification starts (true) and stops (false), outside the loop.
	Output func(identifying bool) error
	// Effect plays a TriggerEffect outside the loop; nil leaves TriggerEffect out.
	Effect func(Effect) error
}

// Server is the Identify cluster server.
type Server struct {
	endpoint.Base
	cfg    Config
	info   im.ClusterInfo
	out    *endpoint.Outlet[bool]
	effect *endpoint.Outlet[Effect]
	time   uint16
	last   Effect
	timer  *endpoint.Timer
}

// New returns a server that is not identifying.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, identify.ID), cfg: cfg,
		out: endpoint.NewOutlet(env, "identify output", cfg.Output), effect: endpoint.NewOutlet(env, "identify effect", cfg.Effect)}
	s.info = im.ClusterInfo{ID: identify.ID, Revision: identify.Revision}
	for _, a := range identify.Attributes {
		s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	for _, c := range identify.Commands {
		if c.ID == identify.CommandIdentify || cfg.Effect != nil {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		}
	}
	return s
}

// IdentifyTime returns the remaining identification time in seconds.
func (s *Server) IdentifyTime() uint16 { return s.time }

// Identifying reports whether the endpoint identifies itself (Groups AddGroupIfIdentifying).
func (s *Server) Identifying() bool { return s.time > 0 }

// LastEffect returns the last TriggerEffect request.
func (s *Server) LastEffect() Effect { return s.last }

// Stop ends the countdown; the endpoint is going away.
func (s *Server) Stop() { s.timer.Stop() }

// StopIdentifying sets IdentifyTime to 0.
func (s *Server) StopIdentifying() { s.set(0, false) }

// set changes IdentifyTime; the countdown is reported only to and from 0 (1.2.5.1).
func (s *Server) set(v uint16, fromTimer bool) {
	prev := s.time
	if prev == v {
		return
	}
	s.time = v
	s.Notify(uint32(identify.AttributeIdentifyTime), fromTimer && v != 0 && prev != 0)
	switch {
	case prev == 0:
		s.out.Send(true)
	case v == 0:
		s.out.Send(false)
	}
	s.timer.Stop()
	if v > 0 {
		s.timer = s.Env.AfterFunc(time.Second, func() { s.set(s.time-1, true) })
	}
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch identify.AttributeID(attr) {
	case identify.AttributeIdentifyTime:
		w.Uint(t, uint64(s.time))
	case identify.AttributeIdentifyType:
		w.Uint(t, uint64(s.cfg.Type))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if identify.AttributeID(attr) != identify.AttributeIdentifyTime {
		return im.UnsupportedWrite
	}
	v, err := endpoint.DecodeUint(r, 0xFFFF)
	if err != nil {
		return err
	}
	s.set(uint16(v), false)
	return nil
}

func (s *Server) Invoke(_ *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	switch identify.CommandID(cmd) {
	case identify.CommandIdentify:
		var q identify.IdentifyRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		s.set(q.IdentifyTime, false)
	case identify.CommandTriggerEffect:
		if s.cfg.Effect == nil {
			return im.Response{}, im.UnsupportedCommand
		}
		var q identify.TriggerEffectRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		s.last = Effect{q.EffectIdentifier, q.EffectVariant}
		switch {
		case s.time == 0:
			s.effect.Send(s.last)
		case q.EffectIdentifier == identify.EffectIdentifierFinishEffect:
			s.set(1, false)
		case q.EffectIdentifier == identify.EffectIdentifierStopEffect:
			s.set(0, false)
		default: // another effect ends the identification and plays
			s.set(0, false)
			s.effect.Send(s.last)
		}
	default:
		return im.Response{}, im.UnsupportedCommand
	}
	return im.Response{}, nil
}

// Package switchcluster is the Switch cluster server (Application Cluster Specification
// 1.6.1, 1.13): NumberOfPositions, CurrentPosition, MultiPressMax and the switch events.
// The event methods follow connectedhomeip SwitchCluster.cpp (commit 3e201930); Click and
// LongPress play the sequences of its ButtonEventsSimulator.cpp for an application that
// learns about a gesture after the fact. CONFORMANCE.md lists the tests.
//
// Methods run on the node loop unless their comment says otherwise.
package switchcluster

import (
	"errors"

	sw "github.com/Domktorymysli/vclu-loom/clusters/switchcluster"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Pressed is the position of a pressed momentary switch; 0 is released.
const Pressed = 1

// Config configures the server.
type Config struct {
	Features          sw.Feature
	NumberOfPositions uint8 // 0: 2
	MultiPressMax     uint8 // with MomentarySwitchMultiPress, at least 2
}

// Server is the Switch cluster server.
type Server struct {
	endpoint.Base
	cfg  Config
	info im.ClusterInfo
	pos  uint8
}

// New returns the server; it refuses fewer than 2 positions and MultiPressMax under 2
// with multi-press (CHIP's constructor dies there).
func New(env *endpoint.Env, cfg Config) (*Server, error) {
	if cfg.NumberOfPositions == 0 {
		cfg.NumberOfPositions = 2
	}
	if cfg.NumberOfPositions < 2 {
		return nil, errors.New("switchcluster: NumberOfPositions under 2")
	}
	if cfg.has(sw.FeatureMomentarySwitchMultiPress) && cfg.MultiPressMax < 2 {
		return nil, errors.New("switchcluster: MultiPressMax under 2")
	}
	s := &Server{Base: endpoint.NewBase(env, sw.ID), cfg: cfg}
	s.info = im.ClusterInfo{ID: sw.ID, Revision: sw.Revision, FeatureMap: uint32(cfg.Features)}
	for _, a := range sw.Attributes {
		if a.ID != sw.AttributeMultiPressMax || cfg.has(sw.FeatureMomentarySwitchMultiPress) {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, e := range sw.Events {
		if cfg.supports(e.ID) {
			s.info.Events = append(s.info.Events, im.EventInfo{ID: uint32(e.ID)})
		}
	}
	return s, nil
}

func (c Config) has(f sw.Feature) bool { return c.Features&f != 0 }

// supports is the conformance of each event (1.13.7).
func (c Config) supports(e sw.EventID) bool {
	switch e {
	case sw.EventSwitchLatched:
		return c.has(sw.FeatureLatchingSwitch)
	case sw.EventInitialPress:
		return c.has(sw.FeatureMomentarySwitch)
	case sw.EventLongPress, sw.EventLongRelease:
		return c.has(sw.FeatureMomentarySwitchLongPress)
	case sw.EventShortRelease:
		return c.has(sw.FeatureMomentarySwitchRelease)
	case sw.EventMultiPressOngoing:
		return c.has(sw.FeatureMomentarySwitchMultiPress) && !c.has(sw.FeatureActionSwitch)
	case sw.EventMultiPressComplete:
		return c.has(sw.FeatureMomentarySwitchMultiPress)
	}
	return false
}

// MultiPressMax returns the MultiPressMax attribute.
func (s *Server) MultiPressMax() uint8 { return s.cfg.MultiPressMax }

// CurrentPosition returns the CurrentPosition attribute.
func (s *Server) CurrentPosition() uint8 { return s.pos }

func (s *Server) valid(p uint8) bool { return p < s.cfg.NumberOfPositions }

// SetCurrentPosition sets CurrentPosition; a position past NumberOfPositions-1 is CONSTRAINT_ERROR.
func (s *Server) SetCurrentPosition(p uint8) error {
	if !s.valid(p) {
		return im.ConstraintError
	}
	if p != s.pos {
		s.pos = p
		s.Notify(uint32(sw.AttributeCurrentPosition), false)
	}
	return nil
}

// log records event e at position p if the features allow it; false when not logged (CHIP's nullopt).
func (s *Server) log(e sw.EventID, p uint8, data im.Encoder) (uint64, bool) {
	if !s.cfg.supports(e) || !s.valid(p) {
		return 0, false
	}
	return s.LogEvent(uint32(e), data)
}

// The events (1.13.7); each returns the event number, false when the features or the position rule it out.
func (s *Server) OnSwitchLatch(p uint8) (uint64, bool) {
	return s.log(sw.EventSwitchLatched, p, &sw.SwitchLatchedEvent{NewPosition: p})
}
func (s *Server) OnInitialPress(p uint8) (uint64, bool) {
	return s.log(sw.EventInitialPress, p, &sw.InitialPressEvent{NewPosition: p})
}
func (s *Server) OnLongPress(p uint8) (uint64, bool) {
	return s.log(sw.EventLongPress, p, &sw.LongPressEvent{NewPosition: p})
}
func (s *Server) OnShortRelease(p uint8) (uint64, bool) {
	return s.log(sw.EventShortRelease, p, &sw.ShortReleaseEvent{PreviousPosition: p})
}
func (s *Server) OnLongRelease(p uint8) (uint64, bool) {
	return s.log(sw.EventLongRelease, p, &sw.LongReleaseEvent{PreviousPosition: p})
}
func (s *Server) OnMultiPressOngoing(p, count uint8) (uint64, bool) {
	return s.log(sw.EventMultiPressOngoing, p, &sw.MultiPressOngoingEvent{NewPosition: p, CurrentNumberOfPressesCounted: count})
}
func (s *Server) OnMultiPressComplete(p, count uint8) (uint64, bool) {
	return s.log(sw.EventMultiPressComplete, p, &sw.MultiPressCompleteEvent{PreviousPosition: p, TotalNumberOfPressesCounted: count})
}

// PressStep is one press of a multi-press: InitialPress, MultiPressOngoing from the
// second press on (not for an Action Switch), ShortRelease (MSR); as the simulator's
// kEmitStartOfMultiPress and kMultiPressButtonRelease states. n counts from 1.
func (s *Server) PressStep(n uint8) {
	_ = s.SetCurrentPosition(Pressed)
	s.OnInitialPress(Pressed)
	if n > 1 && (!s.cfg.has(sw.FeatureMomentarySwitchMultiPress) || n <= s.cfg.MultiPressMax) {
		s.OnMultiPressOngoing(Pressed, n)
	}
	s.OnShortRelease(Pressed)
	_ = s.SetCurrentPosition(0)
}

// Complete ends a multi-press of n presses (MultiPressComplete; 0 past MultiPressMax).
func (s *Server) Complete(n uint8) {
	if n > s.cfg.MultiPressMax {
		n = 0
	}
	s.OnMultiPressComplete(Pressed, n)
}

// Click reports n short presses at once, then MultiPressComplete; safe from any goroutine.
// An Action Switch reports one InitialPress for the whole sequence (simulator, AS).
func (s *Server) Click(n uint8) error {
	if n == 0 {
		return nil
	}
	return s.Env.Run(func() {
		if s.cfg.has(sw.FeatureActionSwitch) {
			_ = s.SetCurrentPosition(Pressed)
			s.OnInitialPress(Pressed)
			_ = s.SetCurrentPosition(0)
		} else {
			for i := uint8(1); i <= n; i++ {
				s.PressStep(i)
			}
		}
		s.Complete(n)
	})
}

// LongPress reports a press held past the long-press time and its release: InitialPress,
// LongPress, LongRelease (ShortRelease without MSL but with MSR); safe from any goroutine.
func (s *Server) LongPress() error {
	return s.Env.Run(func() {
		_ = s.SetCurrentPosition(Pressed)
		s.OnInitialPress(Pressed)
		s.OnLongPress(Pressed)
		_ = s.SetCurrentPosition(0)
		if _, ok := s.OnLongRelease(Pressed); !ok {
			s.OnShortRelease(Pressed)
		}
	})
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch sw.AttributeID(attr) {
	case sw.AttributeNumberOfPositions:
		w.Uint(t, uint64(s.cfg.NumberOfPositions))
	case sw.AttributeCurrentPosition:
		w.Uint(t, uint64(s.pos))
	case sw.AttributeMultiPressMax:
		if !s.cfg.has(sw.FeatureMomentarySwitchMultiPress) {
			return im.UnsupportedAttribute
		}
		w.Uint(t, uint64(s.cfg.MultiPressMax))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

func (s *Server) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

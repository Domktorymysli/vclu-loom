// Package scenes is the Scenes Management cluster server (Application Cluster
// Specification 1.6.1, 1.4), minimal: a per-fabric scene table for group 0 only
// (the node has no groups yet, so any other group is INVALID_COMMAND), persisted,
// with AddScene, ViewScene, RemoveScene, RemoveAllScenes, StoreScene, RecallScene,
// GetSceneMembership, CopyScene and the global scene for On/Off. Extension field
// sets go to handlers (the On/Off and Level Control servers of the endpoint).
// Statuses follow connectedhomeip ScenesManagementCluster.cpp (commit 3e201930);
// CONFORMANCE.md lists tests and gaps.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop.
package scenes

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Limits: CHIP's defaults (16 scenes, per fabric (16-1)/2), names of 16 bytes, 60000 s transitions.
const (
	DefaultTableSize = 16
	maxName          = 16
	maxTransitionMs  = 60000000
	maxSceneID       = 0xFE
)

// Handler saves and recalls the scene attributes of one cluster on the endpoint.
type Handler interface {
	Info() *im.ClusterInfo
	SceneSave() []sm.AttributeValuePairStruct
	SceneValidate([]sm.AttributeValuePairStruct) error
	SceneApply([]sm.AttributeValuePairStruct, time.Duration) error
}

// Config configures the server.
type Config struct {
	TableSize uint16 // 0: DefaultTableSize
}

type scene = sm.AddSceneRequest // GroupID, SceneID, TransitionTime (ms), SceneName, extension field sets

type fabricState struct {
	scenes  []scene
	current uint8
	group   dm.GroupID
	valid   bool
}

// Server is the Scenes Management cluster server.
type Server struct {
	endpoint.Base
	cfg      Config
	info     im.ClusterInfo
	handlers []Handler
	fabrics  map[uint8]*fabricState
	loaded   bool // every stored fabric table is in fabrics
}

// New returns the server.
func New(env *endpoint.Env, cfg Config) *Server {
	if cfg.TableSize == 0 {
		cfg.TableSize = DefaultTableSize
	}
	s := &Server{Base: endpoint.NewBase(env, sm.ID), cfg: cfg, fabrics: map[uint8]*fabricState{}}
	s.info = im.ClusterInfo{ID: sm.ID, Revision: sm.Revision, FeatureMap: uint32(sm.FeatureSceneNames)}
	for _, a := range sm.Attributes {
		if a.ID != sm.AttributeDoNotUse {
			s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, c := range sm.Commands {
		if c.Direction == "commandToServer" {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		} else {
			s.info.Generated = append(s.info.Generated, uint32(c.ID))
		}
	}
	return s
}

// Handle adds the scene handler of a cluster of the endpoint.
func (s *Server) Handle(h Handler) { s.handlers = append(s.handlers, h) }

func (s *Server) perFabric() int { return (int(s.cfg.TableSize) - 1) / 2 }

// total counts the scenes of all fabrics: the endpoint's table is shared (CHIP's endpoint entry count).
func (s *Server) total() int {
	if !s.loaded {
		s.loaded = true
		keys, _ := s.Env.Storage().Keys()
		p := endpoint.ScenePrefix(s.Env.Endpoint)
		for _, k := range keys {
			if n, err := strconv.ParseUint(strings.TrimPrefix(k, p), 10, 8); err == nil && strings.HasPrefix(k, p) && n > 0 {
				s.state(uint8(n))
			}
		}
	}
	n := 0
	for _, f := range s.fabrics {
		n += len(f.scenes)
	}
	return n
}

// remaining is a fabric's RemainingCapacity: its own room, at most the table's (CHIP GetRemainingCapacity).
func (s *Server) remaining(f *fabricState) uint8 {
	return uint8(max(0, min(s.perFabric()-len(f.scenes), int(s.cfg.TableSize)-s.total())))
}

func (s *Server) key(fabric uint8) string {
	return fmt.Sprintf("%s%d", endpoint.ScenePrefix(s.Env.Endpoint), fabric)
}

// state loads a fabric's scene table on first use.
func (s *Server) state(fabric uint8) *fabricState {
	if f, ok := s.fabrics[fabric]; ok {
		return f
	}
	f := &fabricState{}
	s.fabrics[fabric] = f
	b, err := s.Env.Storage().Get(s.key(fabric))
	if err != nil {
		return f
	}
	r := tlv.NewReader(b)
	if r.Next() != nil || r.Enter() != nil {
		return f
	}
	for r.Next() == nil && r.Kind() != tlv.KindEnd {
		var sc scene
		if sc.DecodeTLV(r) != nil {
			s.Env.Log("endpoint %d: scene table of fabric %d unreadable", s.Env.Endpoint, fabric)
			f.scenes = nil
			return f
		}
		f.scenes = append(f.scenes, sc)
	}
	return f
}

func (s *Server) save(fabric uint8) {
	w := tlv.NewWriter()
	w.StartArray(tlv.Anonymous())
	for i := range s.fabrics[fabric].scenes {
		_ = s.fabrics[fabric].scenes[i].EncodeTLV(w, tlv.Anonymous())
	}
	w.End()
	if b, err := w.Bytes(); err == nil {
		if err := s.Env.Storage().Set(s.key(fabric), b); err != nil {
			s.Env.Log("endpoint %d: save scenes: %v", s.Env.Endpoint, err)
		}
	}
	s.Notify(uint32(sm.AttributeFabricSceneInfo), false)
}

// RemoveFabric drops a removed fabric's scene table.
func (s *Server) RemoveFabric(fabric uint8) {
	delete(s.fabrics, fabric)
	_ = s.Env.Storage().Delete(s.key(fabric))
	s.Notify(uint32(sm.AttributeFabricSceneInfo), false)
}

func (f *fabricState) find(g dm.GroupID, id uint8) int {
	return slices.IndexFunc(f.scenes, func(sc scene) bool { return sc.GroupID == g && sc.SceneID == id })
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(ctx *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch sm.AttributeID(attr) {
	case sm.AttributeSceneTableSize:
		w.Uint(t, uint64(s.cfg.TableSize))
	case sm.AttributeFabricSceneInfo: // the accessing fabric's entry only
		w.StartArray(t)
		if fab := ctx.Fabric(); fab != 0 {
			f := s.state(fab)
			info := sm.SceneInfoStruct{SceneCount: uint8(len(f.scenes)), CurrentScene: f.current, CurrentGroup: f.group,
				SceneValid: f.valid, RemainingCapacity: s.remaining(f), FabricIndex: dm.FabricIndex(fab)}
			if err := info.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

func (s *Server) handler(cluster dm.ClusterID) Handler {
	for _, h := range s.handlers {
		if h.Info().ID == uint32(cluster) {
			return h
		}
	}
	return nil
}

// put adds or replaces a scene; a new scene needs room in the fabric's share of the table.
func (s *Server) put(fabric uint8, sc scene) im.Status {
	f := s.state(fabric)
	if i := f.find(sc.GroupID, sc.SceneID); i >= 0 {
		f.scenes[i] = sc
	} else {
		if s.remaining(f) == 0 {
			return im.ResourceExhausted
		}
		f.scenes = append(f.scenes, sc)
	}
	if f.group == sc.GroupID && f.current == sc.SceneID {
		f.valid = false
	}
	s.save(fabric)
	return im.Success
}

func (s *Server) addScene(fabric uint8, q sm.AddSceneRequest) im.Status {
	switch {
	case q.GroupID != 0:
		return im.InvalidCommand // no group table yet: only group 0 exists
	case q.SceneID > maxSceneID, q.TransitionTime > maxTransitionMs, len(q.SceneName) > maxName:
		return im.ConstraintError
	}
	var kept []sm.ExtensionFieldSetStruct
	for _, e := range q.ExtensionFieldSetStructs {
		h := s.handler(e.ClusterID)
		if h == nil {
			continue // a cluster not on the endpoint is ignored
		}
		if err := h.SceneValidate(e.AttributeValueList); err != nil {
			return im.StatusOf(err).Status
		}
		// A repeated cluster: the last set wins (as CHIP's DuplicateFieldSets).
		kept = slices.DeleteFunc(kept, func(k sm.ExtensionFieldSetStruct) bool { return k.ClusterID == e.ClusterID })
		kept = append(kept, e)
	}
	q.ExtensionFieldSetStructs = kept
	return s.put(fabric, q)
}

func (s *Server) storeScene(fabric uint8, g dm.GroupID, id uint8) im.Status {
	if g != 0 {
		return im.InvalidCommand
	}
	if id > maxSceneID {
		return im.ConstraintError
	}
	f := s.state(fabric)
	sc := scene{GroupID: g, SceneID: id}
	if i := f.find(g, id); i >= 0 {
		sc = f.scenes[i]
	}
	sc.ExtensionFieldSetStructs = nil
	for _, h := range s.handlers {
		sc.ExtensionFieldSetStructs = append(sc.ExtensionFieldSetStructs,
			sm.ExtensionFieldSetStruct{ClusterID: dm.ClusterID(h.Info().ID), AttributeValueList: h.SceneSave()})
	}
	if st := s.put(fabric, sc); st != im.Success {
		return st
	}
	f.current, f.group, f.valid = id, g, true
	s.Notify(uint32(sm.AttributeFabricSceneInfo), false)
	return im.Success
}

func (s *Server) recall(fabric uint8, g dm.GroupID, id uint8, tt dm.Optional[dm.Nullable[uint32]]) error {
	if g != 0 {
		return im.InvalidCommand
	}
	f := s.state(fabric)
	i := f.find(g, id)
	if i < 0 {
		return im.NotFound
	}
	sc := f.scenes[i]
	ms := sc.TransitionTime
	if v, ok := tt.Get(); ok {
		if x, ok := v.Get(); ok {
			ms = x
		}
	}
	for _, e := range sc.ExtensionFieldSetStructs {
		if h := s.handler(e.ClusterID); h != nil {
			if err := h.SceneApply(e.AttributeValueList, time.Duration(ms)*time.Millisecond); err != nil {
				return err
			}
		}
	}
	f.current, f.group, f.valid = id, g, true
	s.Notify(uint32(sm.AttributeFabricSceneInfo), false)
	return nil
}

// StoreGlobalScene stores the global scene (group 0, scene 0) for On/Off OffWithEffect.
func (s *Server) StoreGlobalScene(fabric uint8) error {
	if st := s.storeScene(fabric, 0, 0); st != im.Success {
		return st
	}
	return nil
}

// RecallGlobalScene recalls the global scene for On/Off OnWithRecallGlobalScene.
func (s *Server) RecallGlobalScene(fabric uint8) error {
	return s.recall(fabric, 0, 0, dm.Optional[dm.Nullable[uint32]]{})
}

// Invoke answers a recall after the outputs took the scene's values (endpoint.Env.Command).
func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	return s.Env.Command(ctx, func() (im.Response, error) { return s.invoke(ctx, cmd, r) })
}

func (s *Server) invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	fab := ctx.Fabric()
	resp := func(f im.Encoder) (im.Response, error) { return im.Response{Command: cmd, Fields: f}, nil }
	switch sm.CommandID(cmd) {
	case sm.CommandAddScene:
		var q sm.AddSceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return resp(&sm.AddSceneResponse{Status: dm.Status(s.addScene(fab, q)), GroupID: q.GroupID, SceneID: q.SceneID})
	case sm.CommandViewScene:
		var q sm.ViewSceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		out := &sm.ViewSceneResponse{GroupID: q.GroupID, SceneID: q.SceneID}
		f := s.state(fab)
		switch i := f.find(q.GroupID, q.SceneID); {
		case q.GroupID != 0:
			out.Status = dm.Status(im.InvalidCommand)
		case q.SceneID > maxSceneID:
			out.Status = dm.Status(im.ConstraintError)
		case i < 0:
			out.Status = dm.Status(im.NotFound)
		default:
			sc := f.scenes[i]
			out.TransitionTime, out.SceneName = dm.Some(sc.TransitionTime), dm.Some(sc.SceneName)
			out.ExtensionFieldSetStructs = dm.Some(sc.ExtensionFieldSetStructs)
		}
		return resp(out)
	case sm.CommandRemoveScene:
		var q sm.RemoveSceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		st := im.Success
		f := s.state(fab)
		switch i := f.find(q.GroupID, q.SceneID); {
		case q.GroupID != 0:
			st = im.InvalidCommand
		case q.SceneID > maxSceneID:
			st = im.ConstraintError
		case i < 0:
			st = im.NotFound
		default:
			f.scenes = slices.Delete(f.scenes, i, i+1)
			if f.group == q.GroupID && f.current == q.SceneID {
				f.valid = false
			}
			s.save(fab)
		}
		return resp(&sm.RemoveSceneResponse{Status: dm.Status(st), GroupID: q.GroupID, SceneID: q.SceneID})
	case sm.CommandRemoveAllScenes:
		var q sm.RemoveAllScenesRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		st := im.Success
		if q.GroupID != 0 {
			st = im.InvalidCommand
		} else {
			f := s.state(fab)
			f.scenes = slices.DeleteFunc(f.scenes, func(sc scene) bool { return sc.GroupID == q.GroupID })
			if f.group == q.GroupID {
				f.valid = false
			}
			s.save(fab)
		}
		return resp(&sm.RemoveAllScenesResponse{Status: dm.Status(st), GroupID: q.GroupID})
	case sm.CommandStoreScene:
		var q sm.StoreSceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return resp(&sm.StoreSceneResponse{Status: dm.Status(s.storeScene(fab, q.GroupID, q.SceneID)), GroupID: q.GroupID, SceneID: q.SceneID})
	case sm.CommandRecallScene:
		var q sm.RecallSceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		if v, ok := q.TransitionTime.Get(); ok {
			if x, ok := v.Get(); ok && x > maxTransitionMs {
				return im.Response{}, im.ConstraintError
			}
		}
		return im.Response{}, s.recall(fab, q.GroupID, q.SceneID, q.TransitionTime)
	case sm.CommandGetSceneMembership:
		var q sm.GetSceneMembershipRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		f := s.state(fab)
		out := &sm.GetSceneMembershipResponse{GroupID: q.GroupID, Capacity: dm.NonNull(s.remaining(f))}
		if q.GroupID != 0 {
			out.Status = dm.Status(im.InvalidCommand)
			return resp(out)
		}
		list := []uint8{}
		for _, sc := range f.scenes {
			if sc.GroupID == q.GroupID {
				list = append(list, sc.SceneID)
			}
		}
		out.SceneList = dm.Some(list)
		return resp(out)
	case sm.CommandCopyScene:
		var q sm.CopySceneRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return resp(&sm.CopySceneResponse{Status: dm.Status(s.copyScene(fab, q)), GroupIdentifierFrom: q.GroupIdentifierFrom,
			SceneIdentifierFrom: q.SceneIdentifierFrom})
	}
	return im.Response{}, im.UnsupportedCommand
}

func (s *Server) copyScene(fabric uint8, q sm.CopySceneRequest) im.Status {
	if q.GroupIdentifierFrom != 0 || q.GroupIdentifierTo != 0 {
		return im.InvalidCommand
	}
	f := s.state(fabric)
	if q.Mode&sm.CopyModeCopyAllScenes != 0 {
		return im.Success // from group 0 to group 0: every scene is already there
	}
	i := f.find(q.GroupIdentifierFrom, q.SceneIdentifierFrom)
	if i < 0 {
		return im.NotFound
	}
	if q.SceneIdentifierTo > maxSceneID {
		return im.ConstraintError
	}
	sc := f.scenes[i]
	sc.GroupID, sc.SceneID = q.GroupIdentifierTo, q.SceneIdentifierTo
	sc.ExtensionFieldSetStructs = slices.Clone(sc.ExtensionFieldSetStructs)
	return s.put(fabric, sc)
}

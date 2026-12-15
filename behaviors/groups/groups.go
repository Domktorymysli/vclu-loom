// Package groups is the Groups cluster server (Application Cluster Specification
// 1.6.1, 1.3), revision 4 with GroupNames, as connectedhomeip GroupsClusterImpl.cpp
// (commit 3e201930). Minimal: the node has no group keys yet (Group Key Management
// keeps only the IPK), so AddGroup answers UNSUPPORTED_ACCESS as CHIP does for a
// group without a key set, and the group table stays empty. CONFORMANCE.md lists
// the tests.
//
// The API is provisional (docs/notes/app-api.md). Methods run on the node loop.
package groups

import (
	"github.com/Domktorymysli/vclu-loom/clusters/groups"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// maxName is GroupDataProvider::GroupInfo::kGroupNameMax (1.3.7.1: max 16).
const maxName = 16

// Config configures the server.
type Config struct {
	// Identifying tells whether the endpoint identifies itself (AddGroupIfIdentifying); nil: never.
	Identifying func() bool
}

// Server is the Groups cluster server.
type Server struct {
	endpoint.Base
	cfg  Config
	info im.ClusterInfo
}

// New returns the server.
func New(env *endpoint.Env, cfg Config) *Server {
	s := &Server{Base: endpoint.NewBase(env, groups.ID), cfg: cfg}
	s.info = im.ClusterInfo{ID: groups.ID, Revision: groups.Revision, FeatureMap: uint32(groups.FeatureGroupNames)}
	for _, a := range groups.Attributes {
		s.info.Attributes = append(s.info.Attributes, endpoint.AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	for _, c := range groups.Commands {
		if c.Direction == "commandToServer" {
			s.info.Accepted = append(s.info.Accepted, endpoint.CommandInfo(uint32(c.ID), c.Access))
		} else {
			s.info.Generated = append(s.info.Generated, uint32(c.ID))
		}
	}
	return s
}

func (s *Server) Info() *im.ClusterInfo { return &s.info }

func (s *Server) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	if groups.AttributeID(attr) != groups.AttributeNameSupport {
		return im.UnsupportedAttribute
	}
	w.Uint(t, uint64(groups.NameSupportGroupNames)) // bit 7 equals FeatureMap bit 0 (1.3.6.1)
	return w.Err()
}

func (s *Server) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return im.UnsupportedWrite }

// addGroup: the group ID must be 1 or more and the name at most 16 bytes; without a
// key set for the group the answer is UNSUPPORTED_ACCESS (1.3.7.1).
func addGroup(id dm.GroupID, name string) im.Status {
	if id == 0 || len(name) > maxName {
		return im.ConstraintError
	}
	return im.UnsupportedAccess
}

func status(id dm.GroupID) im.Status {
	if id == 0 {
		return im.ConstraintError
	}
	return im.NotFound
}

func (s *Server) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	switch groups.CommandID(cmd) {
	case groups.CommandAddGroup:
		var q groups.AddGroupRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return im.Response{Command: cmd, Fields: &groups.AddGroupResponse{Status: dm.Enum8(addGroup(q.GroupID, q.GroupName)), GroupID: q.GroupID}}, nil
	case groups.CommandViewGroup:
		var q groups.ViewGroupRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return im.Response{Command: cmd, Fields: &groups.ViewGroupResponse{Status: dm.Enum8(status(q.GroupID)), GroupID: q.GroupID}}, nil
	case groups.CommandGetGroupMembership:
		var q groups.GetGroupMembershipRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		// Capacity null: unknown whether more groups may be added (1.3.7.4).
		return im.Response{Command: cmd, Fields: &groups.GetGroupMembershipResponse{Capacity: dm.Null[uint8]()}}, nil
	case groups.CommandRemoveGroup:
		var q groups.RemoveGroupRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		return im.Response{Command: cmd, Fields: &groups.RemoveGroupResponse{Status: dm.Enum8(status(q.GroupID)), GroupID: q.GroupID}}, nil
	case groups.CommandRemoveAllGroups:
		return im.Response{}, nil
	case groups.CommandAddGroupIfIdentifying:
		var q groups.AddGroupIfIdentifyingRequest
		if err := im.DecodeFields(r, &q); err != nil {
			return im.Response{}, err
		}
		if s.cfg.Identifying == nil || !s.cfg.Identifying() {
			return im.Response{}, nil
		}
		return im.Response{}, addGroup(q.GroupID, q.GroupName)
	}
	return im.Response{}, im.UnsupportedCommand
}

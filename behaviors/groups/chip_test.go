package groups

// Ports of the cases of connectedhomeip src/app/clusters/groups-server/tests/TestGroupsCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests) that hold without
// group keys. Cases that add a group after SetupKeySet/MapGroupToKeyset are not ported:
// the node has no group key sets yet (CONFORMANCE.md).

import (
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/clusters/groups"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
)

func respStatus(t *testing.T, res im.Response, err error) im.Status {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	switch f := res.Fields.(type) {
	case *groups.AddGroupResponse:
		return im.Status(f.Status)
	case *groups.ViewGroupResponse:
		return im.Status(f.Status)
	case *groups.RemoveGroupResponse:
		return im.Status(f.Status)
	}
	t.Fatalf("response %T", res.Fields)
	return 0
}

func newServer(identifying bool) *Server {
	env, _, _ := et.Env(nil)
	return New(env, Config{Identifying: func() bool { return identifying }})
}

// TestGroupsCluster.cpp:181 TestReadAttributes.
func TestCHIPReadAttributes(t *testing.T) {
	s := newServer(false)
	v, _, err := et.ReadUint(s, uint32(groups.AttributeNameSupport))
	if err != nil || v&0x80 == 0 || s.Info().FeatureMap&1 == 0 || s.Info().Revision != 4 {
		t.Errorf("NameSupport %x FeatureMap %d Revision %d %v", v, s.Info().FeatureMap, s.Info().Revision, err)
	}
}

// TestGroupsCluster.cpp:217 TestAddGroupInvalidId, :226 TestAddGroupLongName, :268 TestAddGroup_UnsupportedAccess.
func TestCHIPAddGroup(t *testing.T) {
	s := newServer(false)
	for _, c := range []struct {
		id   dm.GroupID
		name string
		want im.Status
	}{{0, "Invalid Group", im.ConstraintError}, {2, "This Group Name Is Way Too Long", im.ConstraintError}, {1, "Test Group", im.UnsupportedAccess}} {
		res, err := et.Invoke(s, uint32(groups.CommandAddGroup), &groups.AddGroupRequest{GroupID: c.id, GroupName: c.name})
		if got := respStatus(t, res, err); got != c.want || res.Fields.(*groups.AddGroupResponse).GroupID != c.id {
			t.Errorf("AddGroup %d %q: %v", c.id, c.name, got)
		}
	}
}

// TestGroupsCluster.cpp:287 TestViewGroup (steps 1 and 4), :322 TestRemoveGroup (NotFound, ConstraintError).
func TestCHIPViewRemove(t *testing.T) {
	s := newServer(false)
	for _, cmd := range []groups.CommandID{groups.CommandViewGroup, groups.CommandRemoveGroup} {
		for id, want := range map[dm.GroupID]im.Status{1: im.NotFound, 0: im.ConstraintError} {
			var req im.Encoder = &groups.ViewGroupRequest{GroupID: id}
			if cmd == groups.CommandRemoveGroup {
				req = &groups.RemoveGroupRequest{GroupID: id}
			}
			res, err := et.Invoke(s, uint32(cmd), req)
			if got := respStatus(t, res, err); got != want {
				t.Errorf("command %d group %d: %v", cmd, id, got)
			}
		}
	}
}

// TestGroupsCluster.cpp:366 TestGetGroupMembership (empty table), :667 TestRemoveAllGroups_NoGroups.
func TestCHIPMembershipEmpty(t *testing.T) {
	s := newServer(false)
	res, err := et.Invoke(s, uint32(groups.CommandGetGroupMembership), &groups.GetGroupMembershipRequest{})
	m, ok := res.Fields.(*groups.GetGroupMembershipResponse)
	if err != nil || !ok || len(m.GroupList) != 0 || !m.Capacity.IsNull() {
		t.Errorf("%v %+v", err, res)
	}
	if res, err := et.Invoke(s, uint32(groups.CommandRemoveAllGroups), nil); err != nil || res.Fields != nil {
		t.Errorf("RemoveAllGroups %v", err)
	}
}

// TestGroupsCluster.cpp:588 _InvalidId, :603 _LongName, :618 _UnsupportedAccess of AddGroupIfIdentifying.
func TestCHIPAddGroupIfIdentifying(t *testing.T) {
	s := newServer(true)
	for _, c := range []struct {
		id   dm.GroupID
		name string
		want im.Status
	}{{0, "Identify", im.ConstraintError}, {1, "This Name Is Way Too Long For Group", im.ConstraintError}, {1, "Identify", im.UnsupportedAccess}} {
		res, err := et.Invoke(s, uint32(groups.CommandAddGroupIfIdentifying), &groups.AddGroupIfIdentifyingRequest{GroupID: c.id, GroupName: c.name})
		if !errors.Is(err, c.want) || res.Fields != nil {
			t.Errorf("%d %q: %v", c.id, c.name, err)
		}
	}
	if _, err := et.Invoke(newServer(false), uint32(groups.CommandAddGroupIfIdentifying), &groups.AddGroupIfIdentifyingRequest{GroupID: 1}); err != nil {
		t.Errorf("not identifying: %v", err)
	}
}

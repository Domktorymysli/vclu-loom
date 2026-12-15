package im_test

import (
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
)

// Ports of connectedhomeip src/app/tests/TestAttributePathExpandIterator.cpp at
// 3e201930 over the mock node of src/app/util/mock/attribute-storage.cpp.

const (
	rev = im.AttrClusterRevision
	fm  = im.AttrFeatureMap
	gen = im.AttrGeneratedCommandList
	acc = im.AttrAcceptedCommandList
	al  = im.AttrAttributeList
)

// cluster lists one cluster's paths as CHIP's tables do: ClusterRevision,
// FeatureMap, the mock attributes, GeneratedCommandList, AcceptedCommandList, AttributeList.
func cluster(ep uint16, cl uint16, mockAttrs ...uint16) []im.ConcretePath {
	c := mockClusterID(cl)
	out := []im.ConcretePath{{ep, c, rev}, {ep, c, fm}}
	for _, a := range mockAttrs {
		out = append(out, im.ConcretePath{Endpoint: ep, Cluster: c, Attribute: mockAttributeID(a)})
	}
	return append(out, im.ConcretePath{ep, c, gen}, im.ConcretePath{ep, c, acc}, im.ConcretePath{ep, c, al})
}

func concat(ps ...[]im.ConcretePath) []im.ConcretePath {
	var out []im.ConcretePath
	for _, p := range ps {
		out = append(out, p...)
	}
	return out
}

// TestAllWildcard (:52), lines 59-115.
var allWildcard = concat(
	cluster(kMockEndpoint1, 1), cluster(kMockEndpoint1, 2, 1),
	cluster(kMockEndpoint2, 1), cluster(kMockEndpoint2, 2, 1, 2), cluster(kMockEndpoint2, 3, 1, 2, 3),
	cluster(kMockEndpoint3, 1, 1), cluster(kMockEndpoint3, 2, 1, 2, 3, 4), cluster(kMockEndpoint3, 3), cluster(kMockEndpoint3, 4),
)

func path(e *uint16, c *uint32, a *uint32) im.AttributePath {
	var p im.AttributePath
	if e != nil {
		p.Endpoint = dm.Some(*e)
	}
	if c != nil {
		p.Cluster = dm.Some(*c)
	}
	if a != nil {
		p.Attribute = dm.Some(*a)
	}
	return p
}

func u16(v uint16) *uint16 { return &v }
func u32(v uint32) *uint32 { return &v }

func TestCHIPAttributePathExpand(t *testing.T) {
	m := chipMockModel()
	expand := func(ps ...im.AttributePath) []im.ConcretePath {
		var out []im.ConcretePath
		for _, p := range ps {
			out = append(out, im.ExpandAttributePath(m, p)...)
		}
		return out
	}
	eq := func(name string, got, want []im.ConcretePath) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\ngot  %v\nwant %v", name, got, want)
		}
	}
	eq("TestAllWildcard:52", expand(im.AttributePath{}), allWildcard)
	eq("TestWildcardEndpoint:139", expand(path(nil, u32(mockClusterID(3)), u32(mockAttributeID(3)))),
		[]im.ConcretePath{{kMockEndpoint2, mockClusterID(3), mockAttributeID(3)}})
	eq("TestWildcardCluster:171", expand(path(u16(kMockEndpoint3), nil, u32(rev))), []im.ConcretePath{
		{kMockEndpoint3, mockClusterID(1), rev}, {kMockEndpoint3, mockClusterID(2), rev},
		{kMockEndpoint3, mockClusterID(3), rev}, {kMockEndpoint3, mockClusterID(4), rev}})
	eq("TestWildcardClusterGlobalAttributeNotInMetadata:206", expand(path(u16(kMockEndpoint3), nil, u32(al))), []im.ConcretePath{
		{kMockEndpoint3, mockClusterID(1), al}, {kMockEndpoint3, mockClusterID(2), al},
		{kMockEndpoint3, mockClusterID(3), al}, {kMockEndpoint3, mockClusterID(4), al}})
	eq("TestWildcardAttribute:242", expand(path(u16(kMockEndpoint2), u32(mockClusterID(3)), nil)), cluster(kMockEndpoint2, 3, 1, 2, 3))
	eq("TestNoWildcard:282", expand(path(u16(kMockEndpoint2), u32(mockClusterID(3)), u32(mockAttributeID(3)))),
		[]im.ConcretePath{{kMockEndpoint2, mockClusterID(3), mockAttributeID(3)}})

	// TestFixedPathExpansion (:315): wildcard paths are validated, concrete ones are not.
	eq("invalid attribute across all clusters", expand(path(nil, nil, u32(122333))), nil)
	eq("invalid cluster, FeatureMap", expand(path(nil, u32(122344), u32(fm))), nil)
	eq("invalid cluster, wildcard attribute", expand(path(nil, u32(122333), nil)), nil)
	eq("concrete invalid path as is", expand(path(u16(1), u32(122344), u32(122333))), []im.ConcretePath{{1, 122344, 122333}})

	// TestMultipleClusInfo (:378): five paths in order.
	eq("TestMultipleClusInfo:378", expand(
		im.AttributePath{},
		path(nil, u32(mockClusterID(3)), u32(mockAttributeID(3))),
		path(u16(kMockEndpoint3), nil, u32(rev)),
		path(u16(kMockEndpoint2), u32(mockClusterID(3)), nil),
		path(u16(kMockEndpoint2), u32(mockClusterID(3)), u32(mockAttributeID(3))),
	), concat(allWildcard,
		[]im.ConcretePath{{kMockEndpoint2, mockClusterID(3), mockAttributeID(3)}},
		[]im.ConcretePath{{kMockEndpoint3, mockClusterID(1), rev}, {kMockEndpoint3, mockClusterID(2), rev},
			{kMockEndpoint3, mockClusterID(3), rev}, {kMockEndpoint3, mockClusterID(4), rev}},
		cluster(kMockEndpoint2, 3, 1, 2, 3),
		[]im.ConcretePath{{kMockEndpoint2, mockClusterID(3), mockAttributeID(3)}},
	))
}

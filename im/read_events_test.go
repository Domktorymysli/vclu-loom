package im_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
)

// Server-side ports of the DataVersionFilter read cases of connectedhomeip
// src/app/tests/TestReadInteraction.cpp at 3e201930: attributes 1 and 2 of endpoint 1
// cluster 6, whose data version is kTestDataVersion1 (3).
func TestCHIPReadDataVersionFilters(t *testing.T) {
	m := &mockModel{}
	m.add(kTestEndpointID, &mockCluster{info: im.ClusterInfo{ID: kTestClusterID, Attributes: []im.AttributeInfo{
		{ID: 1, Read: access.View}, {ID: 2, Read: access.View}}}, version: kTestDataVersion1})
	s := newServer(m)
	filter := func(e uint16, c uint32, v uint32) im.DataVersionFilter {
		return im.DataVersionFilter{Path: im.ClusterPath{Endpoint: dm.Some(e), Cluster: dm.Some(c)}, DataVersion: v}
	}
	const kTestDataVersion2, kInvalidTestEndpoint = 5, 4
	for _, c := range []struct {
		name    string
		filters []im.DataVersionFilter
		want    int
	}{
		{"TestReadRoundtripWithDataVersionFilter (:1431)", []im.DataVersionFilter{filter(1, 6, kTestDataVersion1)}, 0},
		{"TestReadRoundtripWithNoMatchPathDataVersionFilter (:1485)",
			[]im.DataVersionFilter{filter(1, kInvalidTestCluster, kTestDataVersion1), filter(kInvalidTestEndpoint, 6, kTestDataVersion2)}, 2},
		{"TestReadRoundtripWithMultiSamePathDifferentDataVersionFilter (:1543)",
			[]im.DataVersionFilter{filter(1, 6, kTestDataVersion1), filter(1, 6, kTestDataVersion2)}, 2},
		{"TestReadRoundtripWithSameDifferentPathsDataVersionFilter (:1602)",
			[]im.DataVersionFilter{filter(1, 6, kTestDataVersion1), filter(kInvalidTestEndpoint, 6, kTestDataVersion2)}, 0},
	} {
		got := read(t, s, pase, im.ReadRequest{AttributeRequests: []im.AttributePath{ap(1, 6, 1), ap(1, 6, 2)}, DataVersionFilters: c.filters})
		if len(got) != c.want {
			t.Errorf("%s: %d attributes, want %d", c.name, len(got), c.want)
		}
	}
}

// Event reads (8.4.3.2 steps 4-6, 7.14.4): concrete path statuses in the spec's order, records
// in event number order, EventFilter, privilege and fabric-sensitive records.
func TestSpecReadEvents(t *testing.T) {
	const evPlain, evAdmin = 0, 1
	m, _ := testModel()
	cl := m.clusters[1][0].(*mockCluster)
	cl.info.Events = []im.EventInfo{{ID: evPlain}, {ID: evAdmin, Read: access.Administer, FabricSensitive: true}}
	es, err := im.NewEventStore(im.EventStoreConfig{Clock: clock.NewFake(time.Unix(0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	entries := append([]access.Entry{{FabricIndex: 1, Privilege: access.Administer, AuthMode: access.CASE, Subjects: []uint64{0x22}}}, acl...)
	s := im.NewServer(im.Config{Model: m, Events: es, Access: func(sd access.SubjectDescriptor, p access.RequestPath, want access.Privilege) bool {
		return access.Check(entries, sd, p, want, nil)
	}})
	log := func(ev uint32, fabric uint8) {
		if _, err := es.Log(im.ConcreteEventPath{Endpoint: 1, Cluster: testCluster, Event: ev}, im.PriorityInfo, fabric, nil); err != nil {
			t.Fatal(err)
		}
	}
	log(evPlain, 0) // 0
	log(evAdmin, 1) // 1
	log(evAdmin, 2) // 2
	log(evPlain, 0) // 3
	log(evAdmin, 0) // 4: fabric-sensitive without a fabric, visible to nobody
	read := func(sd access.SubjectDescriptor, req im.ReadRequest) []im.EventReport {
		t.Helper()
		req.FabricFiltered = true
		rep, err := s.Read(&im.Context{Subject: sd}, req)
		if err != nil {
			t.Fatal(err)
		}
		ms, err := rep.Messages()
		if err != nil {
			t.Fatal(err)
		}
		var out []im.EventReport
		for _, b := range ms {
			r, err := im.DecodeReportData(b)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, r.EventReports...)
		}
		return out
	}
	numbers := func(rs []im.EventReport) []uint64 {
		var out []uint64
		for _, r := range rs {
			if r.Data != nil {
				out = append(out, r.Data.EventNumber)
			}
		}
		return out
	}
	wild := []im.EventPath{{}}
	admin1 := access.SubjectDescriptor{AuthMode: access.CASE, Subject: 0x22, FabricIndex: 1}
	for _, c := range []struct {
		name string
		sd   access.SubjectDescriptor
		req  im.ReadRequest
		want []uint64
	}{
		// An administrator on fabric 1 gets fabric 1's admin record, not fabric 2's (7.14.4).
		{"admin of fabric 1", admin1, im.ReadRequest{EventRequests: wild}, []uint64{0, 1, 3}},
		// case1 has Operate on endpoint 1: the Administer event is not visible.
		{"operate", case1, im.ReadRequest{EventRequests: wild}, []uint64{0, 3}},
		{"filter", admin1, im.ReadRequest{EventRequests: wild, EventFilters: []im.EventFilter{{EventMin: 2}}}, []uint64{3}},
		{"filter for another node (no session here)", admin1, im.ReadRequest{EventRequests: wild,
			EventFilters: []im.EventFilter{{Node: dm.Some[uint64](0x99), EventMin: 2}}}, []uint64{0, 1, 3}},
		{"concrete", admin1, im.ReadRequest{EventRequests: []im.EventPath{eventPath(1, testCluster, evPlain)}}, []uint64{0, 3}},
	} {
		if got := numbers(read(c.sd, c.req)); !slicesEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// A removed fabric's records go; others stay (the index may be reused).
	es.FabricRemoved(1)
	if got := numbers(read(admin1, im.ReadRequest{EventRequests: wild})); !slicesEqual(got, []uint64{0, 3}) {
		t.Errorf("after removing fabric 1: %v", got)
	}
	if n := len(es.Since(0, nil)); n != 4 {
		t.Errorf("%d records after removing fabric 1, want 4", n)
	}
	es.FabricRemoved(0) // fabric 0 is not a fabric
	if n := len(es.Since(0, nil)); n != 4 {
		t.Errorf("%d records after FabricRemoved(0)", n)
	}
	// Concrete paths that fail get an EventStatusIB, in the order of 8.4.3.2 step 4.a.
	for _, c := range []struct {
		sd   access.SubjectDescriptor
		path im.EventPath
		want im.Status
	}{
		{admin1, eventPath(9, testCluster, evPlain), im.UnsupportedEndpoint},
		{admin1, eventPath(1, 0x99, evPlain), im.UnsupportedCluster},
		{admin1, eventPath(1, testCluster, 7), im.UnsupportedEvent},
		{case1, eventPath(2, 0x0008, 0), im.UnsupportedAccess}, // before existence
		{case1, eventPath(1, testCluster, evAdmin), im.UnsupportedAccess},
	} {
		rs := read(c.sd, im.ReadRequest{EventRequests: []im.EventPath{c.path}})
		if len(rs) != 1 || rs[0].Status == nil || rs[0].Status.Status.Status != c.want {
			t.Errorf("%+v: %+v", c.path, rs)
		}
	}
}

func slicesEqual(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

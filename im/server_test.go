package im_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Server tests against the processing rules of spec 8.4.3.2 (read), 8.7.3 (write)
// and 8.8.2.3 (invoke), on a mock data model and chosen subjects.

var (
	pase  = access.SubjectDescriptor{AuthMode: access.PASE, Subject: access.PASESubject(0), IsCommissioning: true}
	case1 = access.SubjectDescriptor{AuthMode: access.CASE, Subject: 0x11, FabricIndex: 1}
)

const (
	testCluster = 0x0006
	attrA       = 0x0000 // readable, writable
	attrWO      = 0x0001 // write only
	attrTimed   = 0x0002 // timed write
	attrList    = 0x0003 // fabric-scoped list
	attrRO      = 0x0004 // read only
	cmdPlain    = 0x00
	cmdTimed    = 0x01
	cmdFabric   = 0x02
	cmdResponse = 0x03
	cmdAdmin    = 0x04
)

func testModel() (*mockModel, *mockCluster) {
	m := &mockModel{}
	c := m.add(1, &mockCluster{info: im.ClusterInfo{ID: testCluster, Revision: 6, FeatureMap: 1,
		Attributes: []im.AttributeInfo{
			{ID: attrA, Read: access.View, Write: access.Operate},
			{ID: attrWO, Write: access.Operate},
			{ID: attrTimed, Read: access.View, Write: access.Operate, Timed: true},
			{ID: attrList, Read: access.View, Write: access.Administer, List: true, FabricScoped: true},
			{ID: attrRO, Read: access.Manage},
		},
		Accepted: []im.CommandInfo{
			{ID: cmdPlain, Privilege: access.Operate}, {ID: cmdTimed, Privilege: access.Operate, Timed: true},
			{ID: cmdFabric, Privilege: access.Operate, FabricScoped: true}, {ID: cmdResponse, Privilege: access.Operate},
			{ID: cmdAdmin, Privilege: access.Administer},
		},
		Generated: []uint32{0x10},
	}, version: 7})
	m.add(2, &mockCluster{info: im.ClusterInfo{ID: 0x0008}})
	return m, c
}

// acl grants case1 View and Operate on endpoint 1 only.
var acl = []access.Entry{{FabricIndex: 1, Privilege: access.Operate, AuthMode: access.CASE, Targets: []access.Target{{Endpoint: dm.Some[uint16](1)}}}}

func newServer(m im.DataModel) *im.Server {
	return im.NewServer(im.Config{Model: m, Access: func(sd access.SubjectDescriptor, p access.RequestPath, want access.Privilege) bool {
		return access.Check(acl, sd, p, want, nil)
	}})
}

func ap(e uint16, c, a uint32) im.AttributePath {
	return im.AttributePath{Endpoint: dm.Some(e), Cluster: dm.Some(c), Attribute: dm.Some(a)}
}

// read returns the attribute reports of all chunks.
func read(t *testing.T, s *im.Server, sd access.SubjectDescriptor, req im.ReadRequest) []im.AttributeReport {
	t.Helper()
	rep, err := s.Read(&im.Context{Subject: sd}, req)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := rep.Messages()
	if err != nil {
		t.Fatal(err)
	}
	var out []im.AttributeReport
	for _, c := range chunks {
		r, err := im.DecodeReportData(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r.AttributeReports...)
	}
	return out
}

func statusOf(t *testing.T, r im.AttributeReport) im.Status {
	t.Helper()
	if r.Status == nil {
		t.Fatalf("data where a status was expected: %+v", r.Data)
	}
	return r.Status.Status.Status
}

// 8.4.3.2 step 1.b: a concrete path gets the first failing status, in the spec's order.
func TestSpecReadConcreteStatuses(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	for _, c := range []struct {
		sd   access.SubjectDescriptor
		path im.AttributePath
		want im.Status
	}{
		{pase, ap(9, testCluster, attrA), im.UnsupportedEndpoint},
		{pase, ap(1, 0x0009, attrA), im.UnsupportedCluster},
		{pase, ap(1, testCluster, 0x77), im.UnsupportedAttribute},
		{pase, ap(1, testCluster, attrWO), im.UnsupportedRead},
		{case1, ap(2, 0x0008, im.AttrClusterRevision), im.UnsupportedAccess}, // no entry for endpoint 2: before existence
		{case1, ap(9, testCluster, attrA), im.UnsupportedAccess},
		{case1, ap(1, testCluster, attrRO), im.UnsupportedAccess}, // Manage needed, Operate granted
		{access.SubjectDescriptor{}, ap(1, testCluster, attrA), im.UnsupportedAccess},
	} {
		got := read(t, s, c.sd, im.ReadRequest{AttributeRequests: []im.AttributePath{c.path}})
		if len(got) != 1 || statusOf(t, got[0]) != c.want {
			t.Errorf("%+v: %+v", c.path, got)
		}
	}
}

// 8.4.3.2 step 1.c: wildcard expansion silently drops what is not readable or not allowed.
func TestSpecReadWildcardDiscards(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	got := read(t, s, case1, im.ReadRequest{AttributeRequests: []im.AttributePath{{}}})
	var paths []uint32
	for _, r := range got {
		if r.Data == nil {
			t.Fatalf("status in a wildcard read: %+v", r.Status)
		}
		if r.Data.Path.Endpoint.Or(0) != 1 {
			t.Fatalf("endpoint 2 not allowed: %+v", r.Data.Path)
		}
		paths = append(paths, r.Data.Path.Attribute.Or(0))
	}
	want := []uint32{im.AttrClusterRevision, im.AttrFeatureMap, attrA, attrTimed, attrList, im.AttrGeneratedCommandList, im.AttrAcceptedCommandList, im.AttrAttributeList}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("%x want %x", paths, want)
	}
	if got := read(t, s, access.SubjectDescriptor{AuthMode: access.CASE, FabricIndex: 2, Subject: 5}, im.ReadRequest{AttributeRequests: []im.AttributePath{{}}}); len(got) != 0 {
		t.Fatalf("no access, got %+v", got)
	}
}

// 8.9.2.6 Valid Read Attribute Paths and 8.9.3 Valid Event Paths: INVALID_ACTION for the whole read.
func TestSpecReadInvalidPaths(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	withIndex := ap(1, testCluster, attrList)
	withIndex.ListIndex = dm.Some(dm.NonNull[uint16](0))
	for _, req := range []im.ReadRequest{
		{AttributeRequests: []im.AttributePath{withIndex}},
		{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1), Attribute: dm.Some[uint32](attrA)}}},
		{EventRequests: []im.EventPath{{Event: dm.Some[uint32](1)}}},
	} {
		if _, err := s.Read(&im.Context{Subject: pase}, req); !errors.Is(err, im.InvalidAction) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// Global attributes (7.13): values derived from the cluster description.
func TestSpecGlobalAttributes(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	values := map[uint32][]tlv.Value{}
	for _, r := range read(t, s, pase, im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](testCluster)}}}) {
		v, err := tlv.Decode(r.Data.Data)
		if err != nil {
			t.Fatal(err)
		}
		values[r.Data.Path.Attribute.Or(0)] = v
		if r.Data.DataVersion.Or(0) != 7 {
			t.Fatal("data version")
		}
	}
	list := func(id uint32) []uint64 {
		var out []uint64
		for _, c := range values[id][0].Children {
			out = append(out, c.Uint)
		}
		return out
	}
	if values[im.AttrClusterRevision][0].Uint != 6 || values[im.AttrFeatureMap][0].Uint != 1 {
		t.Fatal("revision or feature map")
	}
	if got := list(im.AttrAttributeList); !reflect.DeepEqual(got, []uint64{0, 1, 2, 3, 4, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD}) {
		t.Fatalf("AttributeList %x", got)
	}
	if got := list(im.AttrAcceptedCommandList); !reflect.DeepEqual(got, []uint64{0, 1, 2, 3, 4}) {
		t.Fatalf("AcceptedCommandList %x", got)
	}
	if got := list(im.AttrGeneratedCommandList); !reflect.DeepEqual(got, []uint64{0x10}) {
		t.Fatalf("GeneratedCommandList %x", got)
	}
}

// 8.4.3.2 step 3.a: a cluster whose matching filters all carry its version is skipped.
func TestSpecDataVersionFilter(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	filter := func(v uint32) im.DataVersionFilter {
		return im.DataVersionFilter{Path: im.ClusterPath{Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](testCluster)}, DataVersion: v}
	}
	req := im.ReadRequest{AttributeRequests: []im.AttributePath{ap(1, testCluster, attrA)}}
	req.DataVersionFilters = []im.DataVersionFilter{filter(7)}
	if got := read(t, s, pase, req); len(got) != 0 {
		t.Fatalf("current version reported: %+v", got)
	}
	req.DataVersionFilters = []im.DataVersionFilter{filter(6)}
	if got := read(t, s, pase, req); len(got) != 1 {
		t.Fatal("old version not reported")
	}
	req.DataVersionFilters = []im.DataVersionFilter{filter(7), filter(6)}
	if got := read(t, s, pase, req); len(got) != 1 {
		t.Fatal("not all matching filters carry the version, yet skipped")
	}
}

// 10.2.3, 10.7.3, 10.6.4.3.1: reports are packed into messages of at most MaxPayload
// bytes; a list too long for one message becomes an empty list and appends.
func TestSpecChunking(t *testing.T) {
	m, c := testModel()
	s := newServer(m)
	var items []tlv.Value
	for i := range 40 {
		items = append(items, tlv.Value{Kind: tlv.KindBytes, Bytes: bytes.Repeat([]byte{byte(i)}, 60)})
	}
	big, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindArray, Children: items}})
	c.values[attrList] = big
	for _, a := range []uint32{attrA, attrTimed} {
		c.values[a], _ = tlv.Encode([]tlv.Value{{Kind: tlv.KindBytes, Bytes: bytes.Repeat([]byte{1}, 700)}})
	}
	rep, err := s.Read(&im.Context{Subject: pase}, im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1)}}})
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := rep.Messages()
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 4 {
		t.Fatalf("%d chunks", len(chunks))
	}
	var got []tlv.Value
	listReports := 0
	for i, b := range chunks {
		if len(b) > im.MaxPayload {
			t.Fatalf("chunk %d is %d bytes", i, len(b))
		}
		r, err := im.DecodeReportData(b)
		if err != nil {
			t.Fatal(err)
		}
		last := i == len(chunks)-1
		if r.MoreChunked == last || r.SuppressResponse != last {
			t.Fatalf("chunk %d: MoreChunked %v SuppressResponse %v", i, r.MoreChunked, r.SuppressResponse)
		}
		for _, a := range r.AttributeReports {
			if a.Data == nil || a.Data.Path.Attribute.Or(0) != attrList {
				continue
			}
			listReports++
			v, _ := tlv.Decode(a.Data.Data)
			if li, ok := a.Data.Path.ListIndex.Get(); ok {
				if !li.IsNull() {
					t.Fatal("list index not null")
				}
				got = append(got, v...)
			} else if len(v[0].Children) != 0 {
				t.Fatal("first list report not empty")
			}
		}
	}
	if listReports != 41 || !reflect.DeepEqual(got, items) {
		t.Fatalf("list rebuilt from %d reports: %d items", listReports, len(got))
	}
}

func wreq(d ...im.AttributeData) im.WriteRequest { return im.WriteRequest{WriteRequests: d} }

func wdata(p im.AttributePath, v uint64) im.AttributeData {
	b, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindUint, Uint: v}})
	return im.AttributeData{Path: p, Data: b}
}

// 8.7.3.2: the statuses of a write, in the spec's order.
func TestSpecWriteStatuses(t *testing.T) {
	m, c := testModel()
	s := newServer(m)
	appendPath := ap(1, testCluster, attrList)
	appendPath.ListIndex = dm.Some(dm.Null[uint16]())
	versioned := wdata(ap(1, testCluster, attrA), 1)
	versioned.DataVersion = dm.Some[uint32](3)
	for _, x := range []struct {
		sd    access.SubjectDescriptor
		timed bool
		d     im.AttributeData
		want  im.Status
	}{
		{pase, false, wdata(ap(1, testCluster, attrA), 5), im.Success},
		{pase, false, wdata(ap(9, testCluster, attrA), 5), im.UnsupportedEndpoint},
		{pase, false, wdata(ap(1, 9, attrA), 5), im.UnsupportedCluster},
		{pase, false, wdata(ap(1, testCluster, 0x77), 5), im.UnsupportedAttribute},
		{pase, false, wdata(ap(1, testCluster, attrRO), 5), im.UnsupportedWrite},
		{case1, false, wdata(ap(2, 0x0008, 0), 5), im.UnsupportedAccess},
		{case1, false, wdata(ap(1, testCluster, attrList), 5), im.UnsupportedAccess}, // Administer needed
		{pase, false, wdata(ap(1, testCluster, attrTimed), 5), im.NeedsTimedInteraction},
		{pase, true, wdata(ap(1, testCluster, attrTimed), 5), im.Success},
		{pase, false, wdata(ap(1, testCluster, attrList), 5), im.UnsupportedAccess}, // fabric-scoped, no fabric
		{pase, false, versioned, im.DataVersionMismatch},
		{pase, false, wdata(ap(1, testCluster, attrA), 0xBAD), im.ConstraintError},
		{access.SubjectDescriptor{AuthMode: access.PASE, IsCommissioning: true, FabricIndex: 1}, false, wdata(appendPath, 5), im.Success},
	} {
		resp, err := s.Write(&im.Context{Subject: x.sd, Timed: x.timed}, wreq(x.d))
		if err != nil || len(resp.WriteResponses) != 1 || resp.WriteResponses[0].Status.Status != x.want {
			t.Errorf("%+v: %+v %v", x.d.Path, resp, err)
		}
	}
	if got := c.writes; !reflect.DeepEqual(got, []string{"replace", "replace", "append"}) {
		t.Fatalf("writes %v", got)
	}
	// Valid Write Attribute Paths: a list index other than null, a missing attribute.
	badIndex := ap(1, testCluster, attrList)
	badIndex.ListIndex = dm.Some(dm.NonNull[uint16](1))
	for _, p := range []im.AttributePath{badIndex, {Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](testCluster)}} {
		if _, err := s.Write(&im.Context{Subject: pase}, wreq(wdata(p, 1))); !errors.Is(err, im.InvalidAction) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	// A wildcard endpoint writes where the attribute exists and reports only those.
	resp, _ := s.Write(&im.Context{Subject: pase}, wreq(wdata(im.AttributePath{Cluster: dm.Some[uint32](testCluster), Attribute: dm.Some[uint32](attrA)}, 9)))
	if len(resp.WriteResponses) != 1 || resp.WriteResponses[0].Path.Endpoint.Or(0) != 1 {
		t.Fatalf("%+v", resp)
	}
}

func cmd(e uint16, id uint32, fields []byte) im.CommandData {
	return im.CommandData{Path: im.Concrete(e, testCluster, id), Fields: fields}
}

// 8.8.2.3: the statuses of an invoke, the response command and CommandRef.
func TestSpecInvokeStatuses(t *testing.T) {
	m, c := testModel()
	s := newServer(m)
	c.invoke = func(ctx *im.Context, id uint32, r *tlv.Reader) (im.Response, error) {
		if id == cmdResponse {
			return im.Response{Command: 0x10, Fields: &echo{}}, nil
		}
		return im.Response{}, nil
	}
	for _, x := range []struct {
		sd    access.SubjectDescriptor
		timed bool
		c     im.CommandData
		want  im.Status
	}{
		{pase, false, cmd(1, cmdPlain, nil), im.Success},
		{pase, false, cmd(9, cmdPlain, nil), im.UnsupportedEndpoint},
		{pase, false, im.CommandData{Path: im.Concrete(1, 9, 0)}, im.UnsupportedCluster},
		{pase, false, cmd(1, 0x77, nil), im.UnsupportedCommand},
		{case1, false, cmd(1, cmdAdmin, nil), im.UnsupportedAccess},
		{case1, false, im.CommandData{Path: im.Concrete(2, 0x0008, 0)}, im.UnsupportedAccess},
		{pase, false, cmd(1, cmdFabric, nil), im.UnsupportedAccess}, // fabric-scoped, no fabric
		{pase, false, cmd(1, cmdTimed, nil), im.NeedsTimedInteraction},
		{pase, true, cmd(1, cmdTimed, nil), im.Success},
	} {
		resp, send, err := s.Invoke(&im.Context{Subject: x.sd, Timed: x.timed}, im.InvokeRequest{InvokeRequests: []im.CommandData{x.c}})
		if err != nil || !send || len(resp.InvokeResponses) != 1 || resp.InvokeResponses[0].Status == nil ||
			resp.InvokeResponses[0].Status.Status.Status != x.want {
			t.Errorf("%+v: %+v %v", x.c.Path, resp, err)
		}
	}
	// A response command echoes the path up to the cluster and the CommandRef (Invoke Execution 1.b).
	req := cmd(1, cmdResponse, nil)
	req.Ref = dm.Some[uint16](17)
	resp, _, err := s.Invoke(&im.Context{Subject: pase}, im.InvokeRequest{InvokeRequests: []im.CommandData{req}})
	if err != nil || resp.InvokeResponses[0].Command == nil {
		t.Fatalf("%+v %v", resp, err)
	}
	got := resp.InvokeResponses[0].Command
	if got.Path != im.Concrete(1, testCluster, 0x10) || got.Ref.Or(0) != 17 || !bytes.Equal(got.Fields, []byte{0x15, 0x24, 0x00, 0x2A, 0x18}) {
		t.Fatalf("%+v", got)
	}
	// SuppressResponse without command data: nothing to send (8.8.3.2).
	if _, send, _ := s.Invoke(&im.Context{Subject: pase}, im.InvokeRequest{SuppressResponse: true, InvokeRequests: []im.CommandData{cmd(1, cmdPlain, nil)}}); send {
		t.Fatal("suppressed response sent")
	}
	// More paths than MaxPathsPerInvoke, none, or a path without a command: INVALID_ACTION (steps 4, 5.a).
	for _, rs := range [][]im.CommandData{{cmd(1, cmdPlain, nil), cmd(1, cmdResponse, nil)}, nil, {{Path: im.CommandPath{Cluster: dm.Some[uint32](testCluster)}}}} {
		if _, _, err := s.Invoke(&im.Context{Subject: pase}, im.InvokeRequest{InvokeRequests: rs}); !errors.Is(err, im.InvalidAction) {
			t.Errorf("%+v: %v", rs, err)
		}
	}
	// Fields that do not decode: INVALID_COMMAND from DecodeFields (Invoke Execution 1.a.i).
	c.invoke = func(_ *im.Context, _ uint32, r *tlv.Reader) (im.Response, error) {
		return im.Response{}, im.DecodeFields(r, &echo{})
	}
	resp, _, _ = s.Invoke(&im.Context{Subject: pase}, im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdPlain, []byte{0x15, 0x2C, 0x00, 0x01, 'x', 0x18})}})
	if resp.InvokeResponses[0].Status.Status.Status != im.InvalidCommand {
		t.Fatalf("%+v", resp.InvokeResponses[0].Status)
	}
}

// echo is a one-field command structure { 0: uint = 42 }.
type echo struct{ v uint64 }

func (e *echo) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	w.Uint(tlv.Context(0), 42)
	w.End()
	return w.Err()
}

func (e *echo) DecodeTLV(r *tlv.Reader) error {
	if err := r.Enter(); err != nil {
		return err
	}
	if err := r.Next(); err != nil {
		return err
	}
	v, err := r.Uint()
	e.v = v
	if err != nil {
		return err
	}
	return r.Exit()
}

// 8.2.5.3 step 4.a, 2.11.2.1: more paths than MaxReadPaths get PATHS_EXHAUSTED, before any work.
func TestReadPathsExhausted(t *testing.T) {
	m, _ := testModel()
	s := newServer(m)
	many := make([]im.AttributePath, im.MaxReadPaths+1)
	for _, req := range []im.ReadRequest{{AttributeRequests: many}, {EventRequests: make([]im.EventPath, im.MaxReadPaths+1)},
		{AttributeRequests: many[:1], DataVersionFilters: make([]im.DataVersionFilter, im.MaxReadPaths+1)}} {
		if _, err := s.Read(&im.Context{Subject: pase}, req); !errors.Is(err, im.PathsExhausted) {
			t.Fatalf("%v", err)
		}
	}
	if _, err := s.Read(&im.Context{Subject: pase}, im.ReadRequest{AttributeRequests: many[:im.MaxReadPaths]}); err != nil {
		t.Fatal(err)
	}
}

// A read of MaxReadPaths wildcards over a large model never holds more than about one
// message plus one request path's expansion: chunks are made one at a time.
func TestReadIsLazy(t *testing.T) {
	m := &mockModel{}
	for e := range uint16(40) {
		for c := range uint32(10) {
			m.add(e+1, &mockCluster{info: im.ClusterInfo{ID: c + 1, Attributes: attrs(1, 2, 3, 4, 5, 6, 7, 8)}})
		}
	}
	s := newServer(m)
	rep, err := s.Read(&im.Context{Subject: pase}, im.ReadRequest{AttributeRequests: make([]im.AttributePath, im.MaxReadPaths)})
	if err != nil {
		t.Fatal(err)
	}
	expansion := 40 * 10 * 13 * 12 // ConcretePaths of one wildcard
	n := 0
	for !rep.Done() {
		if _, err := rep.Next(); err != nil {
			t.Fatal(err)
		}
		n++
		if b := rep.Buffered(); b > im.MaxPayload+expansion {
			t.Fatalf("after %d messages the report holds %d bytes", n, b)
		}
	}
	if n < 100 {
		t.Fatalf("only %d messages", n)
	}
}

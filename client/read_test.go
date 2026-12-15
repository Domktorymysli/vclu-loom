package client

import (
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Ports of connectedhomeip src/app/tests/TestBufferedReadCallback.cpp at 3e201930: the
// assembler gets attribute data IBs as a server sends them and must hand over the same
// sequence as BufferedReadCallback. A is Int8u, B Int32u, C a list of structures, D a list
// of uint8; "|e" a FAILURE status, C0 C1 AppendItems.

type step struct {
	kind      string // A B C[] C[2] C* (C[] then 512 appends) D[] D[2] D* C|e D|e
	discarded bool
}

const (
	attrA, attrB, attrC, attrD = 0, 1, 2, 3
)

func listOf(n int, structs bool) []tlv.Value {
	l := tlv.Value{Kind: tlv.KindArray}
	for i := 0; i < n; i++ {
		l.Children = append(l.Children, item(i, structs))
	}
	return []tlv.Value{l}
}

func item(i int, structs bool) tlv.Value {
	if structs {
		return tlv.Value{Kind: tlv.KindStruct, Children: []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindUint, Uint: uint64(i)}}}
	}
	return tlv.Value{Kind: tlv.KindUint, Uint: uint64(i % 256)}
}

func ib(attr uint32, v []tlv.Value, appendItem bool) im.AttributeReport {
	b, _ := tlv.Encode(v)
	p := Path(0, testCluster, attr)
	if appendItem {
		p.ListIndex = dm.Some(dm.Null[uint16]())
	}
	return im.AttributeReport{Data: &im.AttributeData{DataVersion: dm.Some[uint32](1), Path: p, Data: b}}
}

func generate(steps []step) []im.AttributeReport {
	var out []im.AttributeReport
	for i, s := range steps {
		switch s.kind {
		case "A":
			out = append(out, ib(attrA, []tlv.Value{{Kind: tlv.KindUint, Uint: uint64(i)}}, false))
		case "B":
			out = append(out, ib(attrB, []tlv.Value{{Kind: tlv.KindUint, Uint: uint64(i)}}, false))
		case "C[]":
			out = append(out, ib(attrC, listOf(0, true), false))
		case "C[2]":
			out = append(out, ib(attrC, listOf(2, true), false))
		case "D[]":
			out = append(out, ib(attrD, listOf(0, false), false))
		case "D[2]":
			out = append(out, ib(attrD, listOf(2, false), false))
		case "C*", "D*":
			a, structs := uint32(attrC), true
			if s.kind == "D*" {
				a, structs = attrD, false
			}
			out = append(out, ib(a, listOf(0, structs), false))
			for j := 0; j < 512; j++ {
				out = append(out, ib(a, []tlv.Value{item(j, structs)}, true))
			}
		case "C|e", "D|e":
			a := uint32(attrC)
			if s.kind == "D|e" {
				a = attrD
			}
			out = append(out, im.AttributeReport{Status: &im.AttributeStatus{Path: Path(0, testCluster, a), Status: im.StatusIB{Status: im.Failure}}})
		}
	}
	return out
}

// validate checks the delivered values against the steps that are not discarded
// (DataSeriesValidator::OnAttributeData).
func validate(t *testing.T, steps []step, got []AttributeValue) {
	t.Helper()
	var want []step
	idx := []int{}
	for i, s := range steps {
		if !s.discarded {
			want = append(want, s)
			idx = append(idx, i)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%v: %d values, want %d", steps, len(got), len(want))
	}
	for k, s := range want {
		v := got[k]
		switch s.kind {
		case "A", "B":
			a := uint32(attrA)
			if s.kind == "B" {
				a = attrB
			}
			n, err := Decode(v, DecodeUint32)
			if v.Path.Attribute != a || err != nil || n != uint32(idx[k]) {
				t.Fatalf("%v step %d: %+v %v", steps, k, v, err)
			}
		case "C|e", "D|e":
			if v.Status == nil || v.Status.Status != im.Failure {
				t.Fatalf("%v step %d: %+v", steps, k, v)
			}
		default:
			n := map[string]int{"C[]": 0, "D[]": 0, "C[2]": 2, "D[2]": 2, "C*": 512, "D*": 512}[s.kind]
			vals, err := tlv.Decode(v.Data)
			if err != nil || len(vals) != 1 || vals[0].Kind != tlv.KindArray || len(vals[0].Children) != n || v.Appended {
				t.Fatalf("%v step %d: %d items, %v", steps, k, len(vals[0].Children), err)
			}
			for i, c := range vals[0].Children {
				if c.Kind == tlv.KindStruct {
					c = c.Children[0]
				}
				if c.Uint != uint64(i%256) && (s.kind[0] == 'D' || c.Uint != uint64(i)) {
					t.Fatalf("%v item %d = %d", steps, i, c.Uint)
				}
			}
		}
	}
}

func runSequence(t *testing.T, steps []step) {
	t.Helper()
	var a assembler
	reps := generate(steps)
	// Spread the IBs over chunks of 7, as a server would.
	for i := 0; i < len(reps); i += 7 {
		j := min(i+7, len(reps))
		if err := a.add(&im.ReportData{AttributeReports: reps[i:j], MoreChunked: j < len(reps)}); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := a.finish()
	if err != nil {
		t.Fatal(err)
	}
	validate(t, steps, rep.Attributes)
}

func s(k string) step { return step{kind: k} }
func d(k string) step { return step{kind: k, discarded: true} }

func TestCHIPBufferedSequences(t *testing.T) { // TestBufferedSequences (:564)
	for _, seq := range [][]step{
		{s("A")}, {s("A"), s("A")}, {s("A"), s("B")}, {s("A"), s("C[]")},
		{d("C[]"), s("C[]")}, {d("C[2]"), s("C[]")}, {d("C[]"), s("C[2]")},
		{s("C[]"), s("A"), s("C[2]")}, {s("C[]"), s("D[]")}, {s("C[2]"), s("D[]")},
		{d("C[2]"), s("C|e")}, {s("A"), s("C|e")}, {s("C|e"), s("C[2]")},
	} {
		runSequence(t, seq)
	}
}

func TestCHIPBufferedChunkedSequences(t *testing.T) { // TestBufferedChunkedSequences (:621)
	runSequence(t, []step{s("C*")})
	runSequence(t, []step{d("C*"), s("C[]")})
	runSequence(t, []step{s("C*"), s("D*")})
}

// TestInvalidInput (:546): list operations without data neither crash nor deliver; here
// a data IB always has data, so the equivalents are an append with a list index and
// IBs whose data is not TLV.
func TestCHIPBufferedInvalidInput(t *testing.T) {
	var a assembler
	bad := ib(attrC, listOf(1, false), true)
	bad.Data.Path.ListIndex = dm.Some(dm.NonNull[uint16](3))
	if err := a.add(&im.ReportData{AttributeReports: []im.AttributeReport{bad}}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	a = assembler{}
	junk := ib(attrC, listOf(1, false), true)
	junk.Data.Data = []byte{0x15}
	if err := a.add(&im.ReportData{AttributeReports: []im.AttributeReport{junk}}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	// An append without a replace is delivered as such, flagged.
	a = assembler{}
	if err := a.add(&im.ReportData{AttributeReports: []im.AttributeReport{ib(attrD, []tlv.Value{item(5, false)}, true)}}); err != nil {
		t.Fatal(err)
	}
	rep, _ := a.finish()
	if len(rep.Attributes) != 1 || !rep.Attributes[0].Appended {
		t.Fatalf("%+v", rep)
	}
}

// Ports of the client cases of src/app/tests/TestReadInteraction.cpp at 3e201930: the device
// answers a read with a crafted report (GenerateReportData, :680).

func crafted(kind string, suppress, withSub bool) []byte {
	rd := im.ReportData{SuppressResponse: suppress}
	if withSub {
		rd.SubscriptionID = dm.Some[uint32](1)
	}
	data, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindStruct, Children: []tlv.Value{{Tag: tlv.Context(1), Kind: tlv.KindBool, Bool: true}}}})
	p := im.AttributePath{Node: dm.Some[uint64](1), Endpoint: dm.Some[uint16](2), Cluster: dm.Some[uint32](3), Attribute: dm.Some[uint32](4)}
	switch kind {
	case "noattr":
		p.Attribute = dm.Optional[uint32]{}
		p.ListIndex = dm.Some(dm.NonNull[uint16](5))
	case "outofrange":
		p.Attribute = dm.Some[uint32](0xFFF18000)
	case "statusok":
		rd.AttributeReports = []im.AttributeReport{{Status: &im.AttributeStatus{Path: im.AttributePath{Endpoint: dm.Some[uint16](2),
			Cluster: dm.Some[uint32](3), Attribute: dm.Some[uint32](4)}, Status: im.StatusIB{Status: im.Success}}}}
		b, _ := rd.Encode()
		return b
	}
	rd.AttributeReports = []im.AttributeReport{{Data: &im.AttributeData{DataVersion: dm.Some[uint32](2), Path: p, Data: data}}}
	b, _ := rd.Encode()
	return b
}

func (x *world) readCrafted(payload []byte) (*scripted, Report, error) {
	return x.readAnswer(im.OpReportData, payload)
}

func (x *world) readAnswer(answer uint8, payload []byte) (*scripted, Report, error) {
	sc := x.script(func(op uint8, _ []byte) []stacktest.Msg {
		if op == im.OpReadRequest {
			return []stacktest.Msg{{Opcode: answer, Payload: payload}}
		}
		return nil
	})
	rep, err := x.read(im.ReadRequest{AttributeRequests: []im.AttributePath{path(2, 3, 4)}})
	x.run()
	return sc, rep, err
}

func TestCHIPReadClient(t *testing.T) { // TestReadClient (:790)
	x := newWorld(t)
	_, rep, err := x.readCrafted(crafted("valid", true, false))
	if err != nil || len(rep.Attributes) != 1 || rep.Attributes[0].Path != (im.ConcretePath{Endpoint: 2, Cluster: 3, Attribute: 4}) ||
		rep.Attributes[0].DataVersion.Or(0) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCHIPReadUnexpectedSubscriptionId(t *testing.T) { // :813
	x := newWorld(t)
	if _, _, err := x.readCrafted(crafted("valid", true, true)); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestCHIPReadClientInvalidReport(t *testing.T) { // :1062, and SuppressResponseFlowWithInvalidReport (:1088)
	for _, suppress := range []bool{true, false} {
		x := newWorld(t)
		sc, _, err := x.readCrafted(crafted("noattr", suppress, false))
		if !errors.Is(err, ErrMalformed) {
			t.Fatal(err)
		}
		// With SuppressResponse no StatusResponse goes back; without it, INVALID_ACTION.
		if got := len(sc.got) > 1; got == suppress {
			t.Fatalf("suppress %v: device got %v", suppress, sc.got)
		}
	}
}

func TestCHIPReadClientInvalidAttributeId(t *testing.T) { // :1143
	x := newWorld(t)
	_, rep, err := x.readCrafted(crafted("outofrange", true, false))
	if err != nil || len(rep.Attributes) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCHIPReadClientAttributeStatusIBWithSuccess(t *testing.T) { // :1175
	x := newWorld(t)
	_, rep, err := x.readCrafted(crafted("statusok", true, false))
	if err != nil || len(rep.Attributes) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCHIPReadClientReceiveInvalidMessage(t *testing.T) { // :4874: a StatusResponse BUSY ends the read
	x := newWorld(t)
	b, _ := im.StatusResponse{Status: im.Busy}.Encode()
	sc, _, err := x.readAnswer(im.OpStatusResponse, b)
	if !errors.Is(err, im.Busy) {
		t.Fatal(err)
	}
	if len(sc.got) != 2 || sc.got[1] != im.OpStatusResponse { // CheckForInvalidAction
		t.Fatalf("device got %v", sc.got)
	}
}

// TestReadRoundtrip (:1352), TestReadWildcard (:1988), TestReadChunking (:2045) against the
// real server: values, a wildcard over the cluster, a report over several chunks with each
// chunk acknowledged, and a list over chunks joined (TestReadChunking.cpp TestListChunking :543).
func TestCHIPReadRoundtrip(t *testing.T) {
	x := newWorld(t)
	x.c.set(attrInt8u, []tlv.Value{{Kind: tlv.KindUint, Uint: 7}})
	rep, err := x.read(im.ReadRequest{AttributeRequests: []im.AttributePath{path(1, testCluster, attrInt8u)}, FabricFiltered: true})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := Decode(rep.Attributes[0], DecodeUint8); err != nil || v != 7 || rep.Attributes[0].DataVersion.Or(0) != x.c.version {
		t.Fatalf("%+v %v", rep, err)
	}
	// Wildcard attribute: the cluster's five attributes and the five globals.
	rep, err = x.read(im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](testCluster)}}})
	if err != nil || len(rep.Attributes) != 10 {
		t.Fatalf("%d %v", len(rep.Attributes), err)
	}
	// Unsupported attribute: a status value.
	rep, err = x.read(im.ReadRequest{AttributeRequests: []im.AttributePath{path(1, testCluster, 0x77)}})
	if err != nil || len(rep.Attributes) != 1 || !errors.Is(rep.Attributes[0].Err(), im.UnsupportedAttribute) {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCHIPReadChunking(t *testing.T) {
	x := newWorld(t)
	x.c.set(attrListInt, u8list(600)) // over several chunks as ReplaceAll + AppendItems
	x.c.set(attrListOct, listOf(40, true))
	sent := x.w.Net.Sent
	rep, err := x.read(im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1)}}})
	if err != nil {
		t.Fatal(err)
	}
	if x.w.Net.Sent-sent < 4 {
		t.Fatalf("not chunked: %d messages", x.w.Net.Sent-sent)
	}
	v, ok := rep.Attribute(1, testCluster, attrListInt)
	l, err := Decode(v, List(DecodeUint8))
	if !ok || err != nil || len(l) != 600 || l[599] != 599%256 {
		t.Fatalf("%v %d %v", ok, len(l), err)
	}
	if len(rep.Attributes) != 10 {
		t.Fatalf("%d values", len(rep.Attributes))
	}
}

// A report past MaxReportBytes ends the read.
func TestReadTooLarge(t *testing.T) {
	var a assembler
	big := make([]byte, 1000)
	for i := 0; i < MaxReportBytes/1000+2; i++ {
		b, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindBytes, Bytes: big}})
		err := a.add(&im.ReportData{AttributeReports: []im.AttributeReport{{Data: &im.AttributeData{Path: Path(1, 2, 3), Data: b}}}})
		if err != nil {
			if !errors.Is(err, ErrTooLarge) {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("no limit")
}

// Tiny values count their bookkeeping too, so a report of many cannot exhaust memory.
func TestReadTooManyValues(t *testing.T) {
	var a assembler
	b, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindBool, Bool: true}})
	for i := 0; i < MaxReportBytes/64; i++ {
		err := a.add(&im.ReportData{AttributeReports: []im.AttributeReport{{Data: &im.AttributeData{Path: Path(1, 2, 3), Data: b}}}})
		if err != nil {
			if !errors.Is(err, ErrTooLarge) {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("%d values accepted", len(a.out.Attributes))
}

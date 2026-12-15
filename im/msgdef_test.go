package im

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Ports of connectedhomeip src/app/tests/TestMessageDef.cpp at 3e201930: each
// Build*/Parse* pair becomes a value encoded with our codec and decoded back with
// the fields the CHIP parser checks. Line numbers are the TEST_F lines.

// Values of the CHIP builders (TestMessageDef.cpp:84-1311).
var (
	chipStatusIB      = StatusIB{Status: InvalidSubscription}
	chipClusterPath   = ClusterPath{Node: some[uint64](1), Endpoint: some[uint16](2), Cluster: some[uint32](3)}
	chipDataVersionIB = DataVersionFilter{Path: chipClusterPath, DataVersion: 2}
	chipEventFilter   = EventFilter{Node: some[uint64](1), EventMin: 2}
	chipAttributePath = AttributePath{EnableTagCompression: some(false), Node: some[uint64](1), Endpoint: some[uint16](2),
		Cluster: some[uint32](3), Attribute: some[uint32](4), ListIndex: some(dm.NonNull[uint16](5))}
	chipEventPath   = EventPath{Node: some[uint64](1), Endpoint: some[uint16](2), Cluster: some[uint32](3), Event: some[uint32](4), IsUrgent: some(true)}
	chipCommandPath = CommandPath{Endpoint: some[uint16](1), Cluster: some[uint32](3), Command: some[uint32](4)}
	// Data, CommandFields and event Data: { 1 = true } (BuildAttributeDataIB and friends).
	chipData      = mustTLV(func(w *tlv.Writer) { w.StartStruct(tlv.Anonymous()); w.Bool(tlv.Context(1), true); w.End() })
	chipEventData = EventData{Path: chipEventPath, EventNumber: 2, Priority: 3, EpochTimestamp: some[uint64](4),
		SystemTimestamp: some[uint64](5), DeltaEpochTimestamp: some[uint64](6), DeltaSystemTimestamp: some[uint64](7), Data: chipData}
	chipEventStatus     = EventStatus{Path: chipEventPath, Status: chipStatusIB}
	chipAttributeStatus = AttributeStatus{Path: chipAttributePath, Status: chipStatusIB}
	chipAttributeData   = AttributeData{DataVersion: some[uint32](2), Path: chipAttributePath, Data: chipData}
	chipCommandData     = CommandData{Path: chipCommandPath, Fields: chipData}
	chipCommandStatus   = CommandStatus{Path: chipCommandPath, Status: chipStatusIB}
)

func mustTLV(f func(w *tlv.Writer)) []byte {
	w := tlv.NewWriter()
	f(w)
	b, err := w.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

type decoder interface{ decode(*tlv.Reader) error }

// roundTripIB encodes an information block with an anonymous tag and decodes it into out.
func roundTripIB(t *testing.T, enc func(w *tlv.Writer, tag tlv.Tag) error, out decoder) {
	t.Helper()
	w := tlv.NewWriter()
	if err := enc(w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if err := out.decode(r); err != nil {
		t.Fatalf("decode %x: %v", b, err)
	}
}

func noErr(f func(w *tlv.Writer, t tlv.Tag)) func(w *tlv.Writer, t tlv.Tag) error {
	return func(w *tlv.Writer, t tlv.Tag) error { f(w, t); return nil }
}

func check[T any](t *testing.T, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestCHIPInformationBlocks(t *testing.T) {
	t.Run("TestStatusIB:1721", func(t *testing.T) {
		var got StatusIB
		roundTripIB(t, noErr(chipStatusIB.Encode), &got)
		check(t, got, chipStatusIB)
		if got.ClusterStatus.Present() {
			t.Fatal("cluster status present")
		}
	})
	t.Run("TestClusterPathIB:1420", func(t *testing.T) {
		var got ClusterPath
		roundTripIB(t, noErr(chipClusterPath.Encode), &got)
		check(t, got, chipClusterPath)
	})
	t.Run("TestDataVersionFilterIB:1329", func(t *testing.T) {
		var got DataVersionFilter
		roundTripIB(t, noErr(chipDataVersionIB.Encode), &got)
		check(t, got, chipDataVersionIB)
	})
	t.Run("TestEventFilter:1374", func(t *testing.T) {
		var got EventFilter
		roundTripIB(t, noErr(chipEventFilter.Encode), &got)
		check(t, got, chipEventFilter)
	})
	t.Run("TestAttributePath:1442", func(t *testing.T) {
		var got AttributePath
		roundTripIB(t, noErr(chipAttributePath.Encode), &got)
		check(t, got, chipAttributePath)
	})
	t.Run("TestEventPath:1489", func(t *testing.T) {
		var got EventPath
		roundTripIB(t, noErr(chipEventPath.Encode), &got)
		check(t, got, chipEventPath)
	})
	t.Run("TestCommandPathIB:1538", func(t *testing.T) {
		var got CommandPath
		roundTripIB(t, noErr(chipCommandPath.Encode), &got)
		check(t, got, chipCommandPath)
	})
	t.Run("TestEventDataIB:1563", func(t *testing.T) {
		var got EventData
		roundTripIB(t, chipEventData.Encode, &got)
		check(t, got, chipEventData)
	})
	t.Run("TestEventStatusIB:1745", func(t *testing.T) {
		var got EventStatus
		roundTripIB(t, noErr(chipEventStatus.Encode), &got)
		check(t, got, chipEventStatus)
	})
	t.Run("TestEventReportIB:1587", func(t *testing.T) {
		var got EventReport
		roundTripIB(t, EventReport{Data: &chipEventData}.Encode, &got)
		check(t, got, EventReport{Data: &chipEventData})
	})
	t.Run("TestAttributeStatusIB:1769", func(t *testing.T) {
		var got AttributeStatus
		roundTripIB(t, noErr(chipAttributeStatus.Encode), &got)
		check(t, got, chipAttributeStatus)
	})
	t.Run("TestAttributeDataIB:1815", func(t *testing.T) {
		var got AttributeData
		roundTripIB(t, chipAttributeData.Encode, &got)
		check(t, got, chipAttributeData)
	})
	t.Run("TestAttributeReportIB:1654", func(t *testing.T) {
		var got AttributeReport
		roundTripIB(t, AttributeReport{Data: &chipAttributeData}.Encode, &got)
		check(t, got, AttributeReport{Data: &chipAttributeData})
	})
	t.Run("TestCommandDataIB:1860", func(t *testing.T) {
		var got CommandData
		roundTripIB(t, chipCommandData.Encode, &got)
		check(t, got, chipCommandData)
	})
	t.Run("TestCommandStatusIB:1884", func(t *testing.T) {
		var got CommandStatus
		roundTripIB(t, noErr(chipCommandStatus.Encode), &got)
		check(t, got, chipCommandStatus)
	})
	t.Run("TestInvokeResponseIBWithCommandDataIB:1908", func(t *testing.T) {
		var got InvokeResponseIB
		roundTripIB(t, InvokeResponseIB{Command: &chipCommandData}.Encode, &got)
		check(t, got, InvokeResponseIB{Command: &chipCommandData})
	})
	t.Run("TestInvokeResponseIBWithCommandStatusIB:1932", func(t *testing.T) {
		var got InvokeResponseIB
		roundTripIB(t, InvokeResponseIB{Status: &chipCommandStatus}.Encode, &got)
		check(t, got, InvokeResponseIB{Status: &chipCommandStatus})
	})
	t.Run("TestInvokeResponseIBWithMalformData:1953", func(t *testing.T) {
		// BuildWrongInvokeResponseIB: an InvokeResponseIB whose CommandDataIB has nothing in it.
		b := mustTLV(func(w *tlv.Writer) {
			w.StartStruct(tlv.Anonymous())
			w.StartStruct(tlv.Context(0))
			w.End()
			w.End()
		})
		r := tlv.NewReader(b)
		_ = r.Next()
		var got InvokeResponseIB
		if err := got.decode(r); err == nil {
			t.Fatal("malformed InvokeResponseIB accepted")
		}
	})
}

// Lists of information blocks (TestDataVersionFilterIBs:1350, TestEventFilters:1395,
// TestAttributePathList:1464, TestEventPaths:1513, TestEventReports:1611,
// TestAttributeReportIBs:1678, TestAttributeStatuses:1793, TestAttributeDataIBs:1839,
// TestInvokeRequests:1977, TestInvokeResponses:1998) are the arrays of the messages below.

func TestCHIPReadRequestMessage(t *testing.T) { // TestReadRequestMessage:2179
	in := ReadRequest{
		AttributeRequests:  []AttributePath{chipAttributePath},
		EventRequests:      []EventPath{chipEventPath},
		EventFilters:       []EventFilter{chipEventFilter},
		FabricFiltered:     true,
		DataVersionFilters: []DataVersionFilter{chipDataVersionIB},
	}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeReadRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPSubscribeRequestMessage(t *testing.T) { // TestSubscribeRequestMessage:2414
	in := SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: 2, MaxIntervalCeiling: 3, ReadRequest: ReadRequest{
		AttributeRequests:  []AttributePath{chipAttributePath},
		EventRequests:      []EventPath{chipEventPath},
		EventFilters:       []EventFilter{chipEventFilter},
		FabricFiltered:     true,
		DataVersionFilters: []DataVersionFilter{chipDataVersionIB},
	}}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSubscribeRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPSubscribeResponseMessage(t *testing.T) { // TestSubscribeResponseMessage:2431
	in := SubscribeResponse{SubscriptionID: 1, MaxInterval: 2}
	b, _ := in.Encode()
	got, err := DecodeSubscribeResponse(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPReportDataMessage(t *testing.T) { // TestReportDataMessage:2162
	in := ReportData{SubscriptionID: some[uint32](2), AttributeReports: []AttributeReport{{Data: &chipAttributeData}},
		EventReports: []EventReport{{Data: &chipEventData}}, MoreChunked: true, SuppressResponse: true}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeReportData(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPEmptyReports(t *testing.T) { // TestEmptyEventReports:1632, TestEmptyAttributeReportIBs:1699
	b := mustTLV(func(w *tlv.Writer) {
		w.StartStruct(tlv.Anonymous())
		w.StartArray(tlv.Context(1))
		w.End()
		w.StartArray(tlv.Context(2))
		w.End()
		w.End()
	})
	got, err := DecodeReportData(b)
	if err != nil || len(got.AttributeReports) != 0 || len(got.EventReports) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCHIPWriteRequestMessage(t *testing.T) { // TestWriteRequestMessage:2196
	in := WriteRequest{SuppressResponse: true, TimedRequest: true, WriteRequests: []AttributeData{chipAttributeData}, MoreChunked: true}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeWriteRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPWriteResponseMessage(t *testing.T) { // TestWriteResponseMessage:2397
	in := WriteResponse{WriteResponses: []AttributeStatus{chipAttributeStatus}}
	b, _ := in.Encode()
	got, err := DecodeWriteResponse(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPInvokeRequestMessage(t *testing.T) { // TestInvokeInvokeRequestMessage:2019
	in := InvokeRequest{SuppressResponse: true, TimedRequest: true, InvokeRequests: []CommandData{chipCommandData}}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeInvokeRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPInvokeResponseMessage(t *testing.T) { // TestInvokeInvokeResponseMessage:2080
	in := InvokeResponse{SuppressResponse: true, InvokeResponses: []InvokeResponseIB{{Command: &chipCommandData}}, MoreChunked: true}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeInvokeResponse(b)
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, in)
}

func TestCHIPTimedRequestMessage(t *testing.T) { // TestTimedRequestMessage:2448
	b, _ := TimedRequest{Timeout: 1}.Encode()
	got, err := DecodeTimedRequest(b)
	if err != nil || got.Timeout != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}

// RequestFlags (TestInvokeRequestMessageRequestFlags:2271, TestWriteRequestMessageRequestFlags:2298):
// a peer at IM revision 14 omits false SuppressResponse and TimedRequest. Every encoding CHIP can
// produce for the 13 cases of kRequestFlagsCases decodes to the flags it carries.
func TestCHIPRequestFlags(t *testing.T) {
	for _, c := range []struct{ suppress, timed, writeSuppress, writeTimed bool }{
		{false, false, false, false}, {true, false, true, false}, {false, true, false, true}, {true, true, true, true},
	} {
		for _, encodeFalse := range []bool{false, true} {
			flags := func(w *tlv.Writer) {
				if c.suppress || encodeFalse {
					w.Bool(tlv.Context(0), c.suppress)
				}
				if c.timed || encodeFalse {
					w.Bool(tlv.Context(1), c.timed)
				}
			}
			inv := mustTLV(func(w *tlv.Writer) {
				w.StartStruct(tlv.Anonymous())
				flags(w)
				w.StartArray(tlv.Context(2))
				w.End()
				w.End()
			})
			m, err := DecodeInvokeRequest(inv)
			if err != nil || m.SuppressResponse != c.suppress || m.TimedRequest != c.timed {
				t.Fatalf("invoke %+v encodeFalse=%v: %+v %v", c, encodeFalse, m, err)
			}
			wr, err := DecodeWriteRequest(inv) // same tags 0, 1, 2
			if err != nil || wr.SuppressResponse != c.suppress || wr.TimedRequest != c.timed {
				t.Fatalf("write %+v encodeFalse=%v: %+v %v", c, encodeFalse, wr, err)
			}
		}
	}
}

// TestCheckPointRollback:2465 tests CHIP's builder checkpoint; here a report
// builder drops IBs that do not fit (TestChunking in read_test.go).

// Ports of connectedhomeip src/app/tests/TestStatusResponseMessage.cpp.
func TestCHIPStatusResponseMessage(t *testing.T) {
	b, _ := StatusResponse{Status: Success}.Encode() // Positive (:91), Negative (:107)
	got, err := DecodeStatusResponse(b)
	if err != nil || got.Status != Success || got.Status == Failure {
		t.Fatalf("%+v %v", got, err)
	}
}

// Ports of connectedhomeip src/app/tests/TestStatusIB.cpp. CHIP converts a
// StatusIB to a CHIP_ERROR and back; here StatusIB.Err and StatusOf do the same.
func TestCHIPStatusIB(t *testing.T) {
	roundTrip := func(s StatusIB) StatusIB { return StatusOf(s.Err()) }
	// TestStatusIBToFromChipError (:60)
	if (StatusIB{Status: Success}).Err() != nil {
		t.Fatal("success is an error")
	}
	for _, s := range []StatusIB{{Status: Success}, {Status: Failure}, {Status: InvalidAction},
		{Status: Failure, ClusterStatus: some[uint8](5)}, {Status: InvalidAction, ClusterStatus: some[uint8](5)}} {
		if s.Status != Success && s.Err() == nil {
			t.Fatalf("%+v: no error", s)
		}
		check(t, roundTrip(s), s)
	}
	// A cluster-specific success is success (:89).
	if (StatusIB{Status: Success, ClusterStatus: some[uint8](5)}).Err() != nil {
		t.Fatal("cluster-specific success is an error")
	}
	// Any other error is FAILURE without a cluster status (:107, CHIP_ERROR_NO_MEMORY).
	check(t, StatusOf(errors.New("no memory")), StatusIB{Status: Failure})
	// TestStatusIBEqualityOperator (:134)
	withCluster, same := StatusIB{Status: Failure, ClusterStatus: some[uint8](2)}, StatusIB{Status: Failure, ClusterStatus: some[uint8](2)}
	if (StatusIB{Status: Failure}) == withCluster || withCluster == (StatusIB{Status: Success, ClusterStatus: some[uint8](2)}) || withCluster != same {
		t.Fatal("equality")
	}
	// ConversionsFromClusterStatusCodeWork (:170)
	check(t, StatusOf(ClusterStatus{Status: Failure, Cluster: 42}), StatusIB{Status: Failure, ClusterStatus: some[uint8](42)})
	check(t, StatusOf(ConstraintError), StatusIB{Status: ConstraintError})
	// TestStatusIBErrorToString (:111): our own text.
	if InvalidAction.Error() != "im: INVALID_ACTION" {
		t.Fatal(InvalidAction.Error())
	}
}

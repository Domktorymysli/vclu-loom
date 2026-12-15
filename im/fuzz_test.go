package im

import (
	"reflect"
	"testing"
)

// Every message decoder on one input: no panic, and whatever decodes re-encodes
// to bytes that decode to the same value.
func FuzzDecode(f *testing.F) {
	seeds := []interface{ Encode() ([]byte, error) }{
		StatusResponse{Status: Busy},
		ReadRequest{AttributeRequests: []AttributePath{chipAttributePath}, EventRequests: []EventPath{chipEventPath},
			EventFilters: []EventFilter{chipEventFilter}, FabricFiltered: true, DataVersionFilters: []DataVersionFilter{chipDataVersionIB}},
		ReportData{AttributeReports: []AttributeReport{{Data: &chipAttributeData}, {Status: &chipAttributeStatus}},
			EventReports: []EventReport{{Data: &chipEventData}, {Status: &chipEventStatus}}, MoreChunked: true},
		WriteRequest{TimedRequest: true, WriteRequests: []AttributeData{chipAttributeData}},
		WriteResponse{WriteResponses: []AttributeStatus{chipAttributeStatus}},
		InvokeRequest{InvokeRequests: []CommandData{chipCommandData}},
		InvokeResponse{InvokeResponses: []InvokeResponseIB{{Command: &chipCommandData}, {Status: &chipCommandStatus}}},
		TimedRequest{Timeout: 7},
		SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 2, ReadRequest: ReadRequest{AttributeRequests: []AttributePath{{}}}},
		SubscribeResponse{SubscriptionID: 1, MaxInterval: 2},
	}
	for _, s := range seeds {
		b, err := s.Encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		stable(t, b, DecodeStatusResponse)
		stable(t, b, DecodeReadRequest)
		stable(t, b, DecodeReportData)
		stable(t, b, DecodeWriteRequest)
		stable(t, b, DecodeWriteResponse)
		stable(t, b, DecodeInvokeRequest)
		stable(t, b, DecodeInvokeResponse)
		stable(t, b, DecodeTimedRequest)
		stable(t, b, DecodeSubscribeRequest)
		stable(t, b, DecodeSubscribeResponse)
	})
}

func stable[M interface{ Encode() ([]byte, error) }](t *testing.T, b []byte, decode func([]byte) (M, error)) {
	m, err := decode(b)
	if err != nil {
		return
	}
	enc, err := m.Encode()
	if err != nil {
		t.Fatalf("%T decoded but does not encode: %v", m, err)
	}
	again, err := decode(enc)
	if err != nil {
		t.Fatalf("%T re-decode: %v", m, err)
	}
	if !reflect.DeepEqual(m, again) {
		t.Fatalf("%T changed:\n%+v\n%+v", m, m, again)
	}
}

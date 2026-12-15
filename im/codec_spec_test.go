package im

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Spec 10.6.2.5: the path examples as TLV lists; omitted tags stay absent (wildcards).
func TestSpecAttributePathExamples(t *testing.T) {
	disco := uint32(0xFFF1FC00) // stands in for "Disco Ball"
	for _, p := range []AttributePath{
		{Endpoint: some[uint16](10), Cluster: some(disco)},
		{Endpoint: some[uint16](10)},
		{},
		{Endpoint: some[uint16](10), Cluster: some(disco), Attribute: some[uint32](3)},
		{Endpoint: some[uint16](10), Cluster: some(disco), Attribute: some[uint32](5), ListIndex: some(dm.NonNull[uint16](4))},
		{Node: some[uint64](0x18B430003020203), Endpoint: some[uint16](10)},
		{Endpoint: some[uint16](10), Cluster: some(disco), Attribute: some[uint32](5), ListIndex: some(dm.Null[uint16]())}, // 10.6.4.5 append
	} {
		var got AttributePath
		roundTripIB(t, noErr(p.Encode), &got)
		check(t, got, p)
	}
	// [[ ]] is an empty list: 0x17 0x18.
	b := mustTLV(func(w *tlv.Writer) { AttributePath{}.Encode(w, tlv.Anonymous()) })
	if !bytes.Equal(b, []byte{0x17, 0x18}) {
		t.Fatalf("%x", b)
	}
}

// Spec 10.6.1 tag order and 10.6.2 / 10.6.12 / 10.7.x tag numbers, byte for byte.
func TestSpecEncodings(t *testing.T) {
	// AttributePathIB [[ Endpoint = 1, Cluster = 0x28, Attribute = 1 ]] (a chip-tool read of VendorName).
	b := mustTLV(func(w *tlv.Writer) {
		AttributePath{Endpoint: some[uint16](0), Cluster: some[uint32](0x28), Attribute: some[uint32](1)}.Encode(w, tlv.Anonymous())
	})
	want := []byte{0x17, 0x24, 0x02, 0x00, 0x24, 0x03, 0x28, 0x24, 0x04, 0x01, 0x18}
	if !bytes.Equal(b, want) {
		t.Fatalf("path %x want %x", b, want)
	}
	// StatusResponseMessage { Status = 0, InteractionModelRevision = 13 }.
	b, _ = StatusResponse{Status: Success}.Encode()
	if want := []byte{0x15, 0x24, 0x00, 0x00, 0x24, 0xFF, 13, 0x18}; !bytes.Equal(b, want) {
		t.Fatalf("status response %x want %x", b, want)
	}
	// TimedRequestMessage { Timeout = 500 }.
	b, _ = TimedRequest{Timeout: 500}.Encode()
	if want := []byte{0x15, 0x25, 0x00, 0xF4, 0x01, 0x24, 0xFF, 13, 0x18}; !bytes.Equal(b, want) {
		t.Fatalf("timed request %x want %x", b, want)
	}
	// ReportDataMessage for a Read: SuppressResponse true (8.4.3.3 item 4.a), MoreChunked omitted when false.
	b, _ = ReportData{SuppressResponse: true}.Encode()
	if want := []byte{0x15, 0x29, 0x04, 0x24, 0xFF, 13, 0x18}; !bytes.Equal(b, want) {
		t.Fatalf("report %x want %x", b, want)
	}
}

// Spec 10.2.2: unknown context tags and other tag forms are ignored, InteractionModelRevision is optional on receipt.
func TestSpecUnknownTagsIgnored(t *testing.T) {
	b := mustTLV(func(w *tlv.Writer) {
		w.StartStruct(tlv.Anonymous())
		w.Uint(tlv.Context(9), 1)
		w.StartStruct(tlv.ImplicitProfile(7))
		w.End()
		w.Uint(tlv.Context(0), uint64(Busy))
		w.End()
	})
	m, err := DecodeStatusResponse(b)
	if err != nil || m.Status != Busy {
		t.Fatalf("%+v %v", m, err)
	}
	// A path with an unknown tag 9 inside.
	b = mustTLV(func(w *tlv.Writer) {
		w.StartList(tlv.Anonymous())
		w.Uint(tlv.Context(2), 1)
		w.Uint(tlv.Context(9), 1)
		w.End()
	})
	r := tlv.NewReader(b)
	_ = r.Next()
	var p AttributePath
	if err := p.decode(r); err != nil || p.Endpoint.Or(0) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
}

// Malformed messages are refused with ErrMalformed, never a panic.
func TestSpecMalformed(t *testing.T) {
	msg := func(f func(w *tlv.Writer)) []byte {
		return mustTLV(func(w *tlv.Writer) { w.StartStruct(tlv.Anonymous()); f(w); w.End() })
	}
	cases := map[string]struct {
		b      []byte
		decode func([]byte) error
	}{
		"empty":          {nil, func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"not a struct":   {[]byte{0x04, 0x00}, func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"no status":      {msg(func(w *tlv.Writer) {}), func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"status 256":     {msg(func(w *tlv.Writer) { w.Uint(tlv.Context(0), 256) }), func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"status signed":  {msg(func(w *tlv.Writer) { w.Int(tlv.Context(0), 0) }), func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"trailing data":  {append(msg(func(w *tlv.Writer) { w.Uint(tlv.Context(0), 0) }), 0x04, 0x00), func(b []byte) error { _, err := DecodeStatusResponse(b); return err }},
		"read no fabric": {msg(func(w *tlv.Writer) {}), func(b []byte) error { _, err := DecodeReadRequest(b); return err }},
		"endpoint 65536": {msg(func(w *tlv.Writer) {
			w.StartArray(tlv.Context(0))
			w.StartList(tlv.Anonymous())
			w.Uint(tlv.Context(2), 65536)
			w.End()
			w.End()
			w.Bool(tlv.Context(3), false)
		}), func(b []byte) error { _, err := DecodeReadRequest(b); return err }},
		"path is a struct": {msg(func(w *tlv.Writer) {
			w.StartArray(tlv.Context(0))
			w.StartStruct(tlv.Anonymous())
			w.End()
			w.End()
			w.Bool(tlv.Context(3), false)
		}), func(b []byte) error { _, err := DecodeReadRequest(b); return err }},
		"repeated path tag": {msg(func(w *tlv.Writer) {
			w.StartArray(tlv.Context(0))
			w.StartList(tlv.Anonymous())
			w.Uint(tlv.Context(2), 1)
			w.Uint(tlv.Context(2), 2)
			w.End()
			w.End()
			w.Bool(tlv.Context(3), false)
		}), func(b []byte) error { _, err := DecodeReadRequest(b); return err }},
		"command fields not a struct": {msg(func(w *tlv.Writer) {
			w.StartArray(tlv.Context(2))
			w.StartStruct(tlv.Anonymous())
			chipCommandPath.Encode(w, tlv.Context(0))
			w.Uint(tlv.Context(1), 1)
			w.End()
			w.End()
		}), func(b []byte) error { _, err := DecodeInvokeRequest(b); return err }},
		"no invoke requests": {msg(func(w *tlv.Writer) { w.Bool(tlv.Context(0), false) }), func(b []byte) error { _, err := DecodeInvokeRequest(b); return err }},
		"report both":        {msg(func(w *tlv.Writer) { w.StartArray(tlv.Context(1)); w.StartStruct(tlv.Anonymous()); w.End(); w.End() }), func(b []byte) error { _, err := DecodeReportData(b); return err }},
	}
	for name, c := range cases {
		if err := c.decode(c.b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

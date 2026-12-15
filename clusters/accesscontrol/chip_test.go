package accesscontrol

// Ports of connectedhomeip src/app/tests/TestAttributeValueEncoder.cpp and
// TestAttributeValueDecoder.cpp at commit 3e201930b3019c69194a6cc46f3505584dffdde0;
// clusters/CONFORMANCE.md lists every case.

import (
	"bytes"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// TestAttributeValueEncoder.cpp: TestEncodeFabricScoped (line 252). The list element that
// passes the fabric filter is AccessControlExtensionStruct{data: empty, fabricIndex: 1}
// (expected bytes, lines 281-284). The filtering itself belongs to the IM layer.
func TestCHIPEncodeFabricScoped(t *testing.T) {
	want := []byte{0x15, 0x30, 0x01, 0x00, 0x24, 0xFE, 0x01, 0x18}
	in := AccessControlExtensionStruct{FabricIndex: 1}
	w := tlv.NewWriter()
	if err := in.EncodeTLV(w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	if got, _ := w.Bytes(); !bytes.Equal(got, want) {
		t.Errorf("% x, want % x", got, want)
	}
	r := tlv.NewReader(want)
	_ = r.Next()
	var out AccessControlExtensionStruct
	if err := out.DecodeTLV(r); err != nil {
		t.Fatal(err)
	}
	if out.FabricIndex != 1 || len(out.Data) != 0 {
		t.Errorf("%+v", out)
	}
}

// TestAttributeValueDecoder.cpp: TestOverwriteFabricIndexInStruct (line 60) and
// TestOverwriteFabricIndexInListOfStructs (line 93). EncodeForWrite leaves FabricIndex out;
// the struct must still decode (spec 7.19.1.9). Loading the accessing fabric into it is IM work.
func TestCHIPDecodeWithoutFabricIndex(t *testing.T) {
	one := []byte{0x15, 0x30, 0x01, 0x00, 0x18}
	r := tlv.NewReader(one)
	_ = r.Next()
	var out AccessControlExtensionStruct
	if err := out.DecodeTLV(r); err != nil {
		t.Fatal(err)
	}
	if out.FabricIndex != 0 {
		t.Errorf("FabricIndex %d", out.FabricIndex)
	}
}

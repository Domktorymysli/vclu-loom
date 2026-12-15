package pyobjects

// Port of connectedhomeip src/controller/python/tests/test_cluster_objects.py at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0; clusters/CONFORMANCE.md lists every case.
// "encode" tests compare our TLV with the tree the Python TLVReader returns; "decode" tests
// write the Python native value with the TLV writer and decode it into the struct.

import (
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type codec interface {
	EncodeTLV(*tlv.Writer, tlv.Tag) error
	DecodeTLV(*tlv.Reader) error
}

// Native values as Python builds them: uint() is unsigned, a plain int is signed.
func u(tag uint8, v uint64) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindUint, Uint: v}
}
func i(tag uint8, v int64) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindInt, Int: v}
}
func s(tag uint8, v string) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindString, Str: v}
}
func b(tag uint8, v []byte) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindBytes, Bytes: v}
}
func st(tag uint8, c ...tlv.Value) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindStruct, Children: c}
}
func arr(tag uint8, c ...tlv.Value) tlv.Value {
	return tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindArray, Children: c}
}

// anon drops the tags of list entries, which are anonymous.
func anon(vs ...tlv.Value) []tlv.Value {
	for k := range vs {
		vs[k].Tag = tlv.Anonymous()
	}
	return vs
}

func top(c ...tlv.Value) tlv.Value { return tlv.Value{Kind: tlv.KindStruct, Children: c} }

func checkEncode(t *testing.T, src string, in codec, want tlv.Value) {
	t.Helper()
	w := tlv.NewWriter()
	if err := in.EncodeTLV(w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	enc, _ := w.Bytes()
	got, err := tlv.Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("%s:\n got %v\nwant %v", src, got, want)
	}
}

func checkDecode(t *testing.T, src string, native tlv.Value, out codec, want any) {
	t.Helper()
	enc, err := tlv.Encode([]tlv.Value{native})
	if err != nil {
		t.Fatal(err)
	}
	r := tlv.NewReader(enc)
	_ = r.Next()
	if err := out.DecodeTLV(r); err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", src, out, want)
	}
}

// test_cluster_objects.py: test_basic_encode (line 50), test_basic_decode (line 55)
func TestCHIPPythonBasic(t *testing.T) {
	checkEncode(t, "test_basic_encode", &C{X: 5, Y: 23}, top(u(0, 5), i(1, 23)))
	checkDecode(t, "test_basic_decode", top(u(0, 5), i(1, 23)), &C{}, &C{X: 5, Y: 23})
}

// test_cluster_objects.py: test_struct_w_array_encode (line 75), test_struct_w_array_decode (line 80)
func TestCHIPPythonStructWithArray(t *testing.T) {
	native := top(arr(0, anon(u(0, 5), u(0, 6))...), i(1, 23))
	checkEncode(t, "test_struct_w_array_encode", &StructWithArray{X: []uint64{5, 6}, Y: 23}, native)
	checkDecode(t, "test_struct_w_array_decode", native, &StructWithArray{}, &StructWithArray{X: []uint64{5, 6}, Y: 23})
}

// test_cluster_objects.py: test_struct_w_string_and_string_encode (line 104), _decode (line 111)
func TestCHIPPythonStructWithEmbeddedStructAndString(t *testing.T) {
	native := top(s(0, "test-str"), st(1, u(0, 12), i(1, 34)), b(2, []byte("byte-string")))
	v := StructWithEmbeddedStructAndString{X: "test-str", Y: C{X: 12, Y: 34}, Z: []byte("byte-string")}
	checkEncode(t, "test_struct_w_string_and_string_encode", &v, native)
	checkDecode(t, "test_struct_w_string_and_string_decode", native, &StructWithEmbeddedStructAndString{}, &v)
}

// test_cluster_objects.py: test_struct_with_array_of_struct_with_array_encode (line 141), _decode (line 162).
// Python's empty W=[] decodes to a nil slice here.
func TestCHIPPythonStructWithArrayOfStructWithArray(t *testing.T) {
	type swa = StructWithArray
	v := StructWithArrayOfStructWithArray{
		X: []string{"test-str1", "test-str2", "test-str3"},
		Y: []C{{12, 34}, {56, 78}, {23, 33}},
		Z: []swa{{[]uint64{12, 34}, 5678}, {[]uint64{1, 3}, 57}, {[]uint64{2, 4}, 68}, {[]uint64{233, 333}, 333}},
		W: []StructWithArrayOfStructWithArray{{X: []string{"test-str4"}, Y: []C{{55, 66}}, Z: []swa{{[]uint64{123}, 456}}}},
	}
	c := func(x uint64, y int64) tlv.Value {
		return tlv.Value{Kind: tlv.KindStruct, Children: []tlv.Value{u(0, x), i(1, y)}}
	}
	sw := func(y int64, xs ...uint64) tlv.Value {
		var es []tlv.Value
		for _, x := range xs {
			es = append(es, tlv.Value{Kind: tlv.KindUint, Uint: x})
		}
		return tlv.Value{Kind: tlv.KindStruct, Children: []tlv.Value{arr(0, es...), i(1, y)}}
	}
	str := func(v string) tlv.Value { return tlv.Value{Kind: tlv.KindString, Str: v} }
	native := top(
		arr(0, str("test-str1"), str("test-str2"), str("test-str3")),
		arr(1, c(12, 34), c(56, 78), c(23, 33)),
		arr(2, sw(5678, 12, 34), sw(57, 1, 3), sw(68, 2, 4), sw(333, 233, 333)),
		arr(3, tlv.Value{Kind: tlv.KindStruct, Children: []tlv.Value{
			arr(0, str("test-str4")), arr(1, c(55, 66)), arr(2, sw(456, 123)), arr(3),
		}}),
	)
	checkEncode(t, "test_struct_with_array_of_struct_with_array_encode", &v, native)
	checkDecode(t, "test_struct_with_array_of_struct_with_array_decode", native, &StructWithArrayOfStructWithArray{}, &v)
}

// test_cluster_objects.py: TestAttributeDescriptor.test_struct_encode (line 224), test_struct_decode (line 229)
func TestCHIPPythonStructAttribute(t *testing.T) {
	checkEncode(t, "test_struct_encode", &C{X: 42, Y: 24}, top(u(0, 42), i(1, 24)))
	checkDecode(t, "test_struct_decode", top(u(0, 42), i(1, 24)), &C{}, &C{X: 42, Y: 24})
}

// test_cluster_objects.py: TestAttributeDescriptor.test_basic_encode (line 201), test_basic_decode (line 206).
// An int attribute value is a bare signed integer; there are no attribute codecs yet, so dm directly.
func TestCHIPPythonIntAttribute(t *testing.T) {
	w := tlv.NewWriter()
	if err := dm.PutInt(w, tlv.Anonymous(), int64(42), 64, false); err != nil {
		t.Fatal(err)
	}
	enc, _ := w.Bytes()
	got, err := tlv.Decode(enc)
	if err != nil || len(got) != 1 || got[0].Kind != tlv.KindInt || got[0].Int != 42 {
		t.Errorf("test_basic_encode: %v %v", got, err)
	}
	r := tlv.NewReader(enc)
	_ = r.Next()
	if v, err := dm.GetInt[int64](r, 64, false); err != nil || v != 42 {
		t.Errorf("test_basic_decode: %d %v", v, err)
	}
}

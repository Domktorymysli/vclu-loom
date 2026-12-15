package unittesting

// Ports of connectedhomeip src/app/tests/TestDataModelSerialization.cpp and
// src/controller/python/tests/test_generated_cluster_objects.py at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0; clusters/CONFORMANCE.md lists every case.

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type codec interface {
	EncodeTLV(*tlv.Writer, tlv.Tag) error
	DecodeTLV(*tlv.Reader) error
}

func encode(t *testing.T, v codec) []byte {
	t.Helper()
	w := tlv.NewWriter()
	if err := v.EncodeTLV(w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// decode positions a reader on the first element, as SetupReader does (line 86).
func decode(b []byte, v codec) error {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return err
	}
	return v.DecodeTLV(r)
}

// encodeStruct is EncodeStruct (line 107): a structure of hand-picked members.
func encodeStruct(t *testing.T, members func(w *tlv.Writer)) []byte {
	t.Helper()
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	members(w)
	w.End()
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var buf4 = []byte{0, 1, 2, 3}

func simple() SimpleStruct {
	return SimpleStruct{A: 20, B: true, C: SimpleValueA, D: buf4, E: "chip", F: SimpleBitmapValueC}
}

func checkSimple(t *testing.T, src string, got, want SimpleStruct) {
	t.Helper()
	if got.A != want.A || got.B != want.B || got.C != want.C || !bytes.Equal(got.D, want.D) ||
		got.E != want.E || got.F != want.F || got.G != want.G || got.H != want.H {
		t.Errorf("%s: got %+v, want %+v", src, got, want)
	}
}

// TestDataModelSerialization.cpp: EncAndDecSimpleStruct (line 134)
func TestCHIPEncAndDecSimpleStruct(t *testing.T) {
	in := simple()
	var out SimpleStruct
	if err := decode(encode(t, &in), &out); err != nil {
		t.Fatal(err)
	}
	checkSimple(t, "EncAndDecSimpleStruct", out, in)
}

// TestDataModelSerialization.cpp: EncAndDecSimpleStructNegativeEnum (line 188). CHIP maps the
// unknown value 10 to kUnknownEnumValue (4) on decode; we keep the value (deliberate difference).
func TestCHIPEncAndDecSimpleStructNegativeEnum(t *testing.T) {
	in := simple()
	in.C = 10
	var out SimpleStruct
	if err := decode(encode(t, &in), &out); err != nil {
		t.Fatal(err)
	}
	if out.C != 10 {
		t.Errorf("c = %d, want 10 kept", out.C)
	}
}

// TestDataModelSerialization.cpp: EncAndDecNestedStruct (line 231)
func TestCHIPEncAndDecNestedStruct(t *testing.T) {
	in := NestedStruct{A: 20, B: true, C: SimpleStruct{A: 11, B: true, C: SimpleValueB, D: buf4, E: "chip"}}
	var out NestedStruct
	if err := decode(encode(t, &in), &out); err != nil {
		t.Fatal(err)
	}
	if out.A != 20 || !out.B {
		t.Errorf("%+v", out)
	}
	checkSimple(t, "EncAndDecNestedStruct", out.C, in.C)
}

// TestDataModelSerialization.cpp: EncAndDecDecodableNestedStructList (line 285)
func TestCHIPEncAndDecDecodableNestedStructList(t *testing.T) {
	in := NestedStructList{A: 20, B: true, C: SimpleStruct{A: 11, B: true, C: SimpleValueB, D: buf4, E: "chip"},
		E: []uint32{10000, 10001, 10002, 10003}, F: [][]byte{buf4, buf4, buf4, buf4}, G: buf4}
	for i := range 4 {
		in.D = append(in.D, SimpleStruct{A: uint8(i), B: true})
	}
	var out NestedStructList
	if err := decode(encode(t, &in), &out); err != nil {
		t.Fatal(err)
	}
	if out.A != 20 || !out.B {
		t.Errorf("%+v", out)
	}
	checkSimple(t, "c", out.C, in.C)
	if len(out.D) != 4 {
		t.Fatalf("d has %d items", len(out.D))
	}
	for i, it := range out.D {
		if it.A != uint8(i) || !it.B {
			t.Errorf("d[%d] = %+v", i, it)
		}
	}
	if !reflect.DeepEqual(out.E, in.E) || !reflect.DeepEqual(out.F, in.F) || !bytes.Equal(out.G, in.G) {
		t.Errorf("e %v f %v g %v", out.E, out.F, out.G)
	}
}

// TestDataModelSerialization.cpp: EncAndDecDecodableDoubleNestedStructList (line 421)
func TestCHIPEncAndDecDecodableDoubleNestedStructList(t *testing.T) {
	var list []SimpleStruct
	for i := range 4 {
		list = append(list, SimpleStruct{A: uint8(35 + i)})
	}
	in := DoubleNestedStructList{A: []NestedStructList{{D: list}, {D: list}, {D: list}, {D: list}}}
	var out DoubleNestedStructList
	if err := decode(encode(t, &in), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.A) != 4 {
		t.Fatalf("a has %d items", len(out.A))
	}
	for _, n := range out.A {
		if len(n.D) != 4 {
			t.Fatalf("d has %d items", len(n.D))
		}
		for j, it := range n.D {
			if it.A != uint8(35+j) {
				t.Errorf("d[%d].a = %d", j, it.A)
			}
		}
	}
}

// TestDataModelSerialization.cpp: OptionalFields (line 491). CHIP decodes a SimpleStruct
// without the mandatory field a and keeps the old value; spec 7.4.1 says elements SHALL be
// present per their conformance, so we refuse it (real disagreement).
func TestCHIPOptionalFields(t *testing.T) {
	s := simple()
	b := encodeStruct(t, func(w *tlv.Writer) {
		w.Bool(tlv.Context(1), s.B)
		w.Uint(tlv.Context(2), uint64(s.C))
		w.OctetString(tlv.Context(3), s.D)
		w.String(tlv.Context(4), s.E)
	})
	out := SimpleStruct{A: 150}
	var fe *dm.FieldError
	if err := decode(b, &out); !errors.Is(err, dm.ErrMissing) || !errors.As(err, &fe) || fe.Field != "A" {
		t.Errorf("got %v, want field A missing", err)
	}
}

// TestDataModelSerialization.cpp: ExtraField (line 557). Its "extra" tag kE+1 is field f since
// SimpleStruct grew f, g, h, so CHIP decodes a struct without g and h; we refuse that (spec 7.4.1).
// The intent, an unknown field is skipped (spec 7.4.1), is checked with every field plus tag 9.
func TestCHIPExtraField(t *testing.T) {
	s := simple()
	members := func(w *tlv.Writer) {
		w.Uint(tlv.Context(0), uint64(s.A))
		w.Bool(tlv.Context(1), s.B)
		w.Uint(tlv.Context(2), uint64(s.C))
		w.OctetString(tlv.Context(3), s.D)
		w.String(tlv.Context(4), s.E)
	}
	literal := encodeStruct(t, func(w *tlv.Writer) {
		members(w)
		w.Uint(tlv.Context(5), uint64(s.A))
	})
	var out SimpleStruct
	if err := decode(literal, &out); !errors.Is(err, dm.ErrMissing) {
		t.Errorf("literal: got %v, want missing g", err)
	}
	full := encodeStruct(t, func(w *tlv.Writer) {
		members(w)
		w.Uint(tlv.Context(5), uint64(s.F))
		w.Float32(tlv.Context(6), 0)
		w.Float64(tlv.Context(7), 0)
		w.Uint(tlv.Context(9), uint64(s.A))
	})
	if err := decode(full, &out); err != nil {
		t.Fatal(err)
	}
	checkSimple(t, "ExtraField", out, s)
}

// TestDataModelSerialization.cpp: InvalidSimpleFieldTypes (line 621)
func TestCHIPInvalidSimpleFieldTypes(t *testing.T) {
	s := simple()
	cases := map[string]func(w *tlv.Writer){
		"case 1: a is a boolean": func(w *tlv.Writer) {
			w.Bool(tlv.Context(0), s.B)
			w.Bool(tlv.Context(1), s.B)
			w.Uint(tlv.Context(2), uint64(s.C))
			w.OctetString(tlv.Context(3), s.D)
			w.String(tlv.Context(4), s.E)
		},
		"case 2: d is a UTF-8 string": func(w *tlv.Writer) {
			w.Uint(tlv.Context(0), uint64(s.A))
			w.Bool(tlv.Context(1), s.B)
			w.Uint(tlv.Context(2), uint64(s.C))
			w.String(tlv.Context(3), s.E)
			w.String(tlv.Context(4), s.E)
		},
	}
	for name, members := range cases {
		var out SimpleStruct
		if err := decode(encodeStruct(t, members), &out); !errors.Is(err, tlv.ErrType) {
			t.Errorf("%s: got %v, want ErrType", name, err)
		}
	}
}

// TestDataModelSerialization.cpp: InvalidListType (line 720). CHIP fails when iterating the
// list; we decode eagerly and fail in DecodeTLV.
func TestCHIPInvalidListType(t *testing.T) {
	b := encodeStruct(t, func(w *tlv.Writer) {
		w.StartArray(tlv.Context(3))
		for _, v := range []uint64{10000, 10001, 10002, 10003} {
			w.Uint(tlv.Anonymous(), v)
		}
		w.End()
	})
	var out NestedStructList
	if err := decode(b, &out); !errors.Is(err, tlv.ErrType) {
		t.Errorf("got %v, want ErrType", err)
	}
	if len(out.D) != 0 {
		t.Errorf("had items: %v", out.D)
	}
}

// nullablesOptionals is NullablesOptionalsEncodeDecodeCheck (line 811) for one encoding.
type nullablesOptionals struct {
	NullableInt            dm.Nullable[uint16]
	OptionalInt            dm.Optional[uint16]
	NullableOptionalInt    dm.Optional[dm.Nullable[uint16]]
	NullableString         dm.Nullable[string]
	OptionalString         dm.Optional[string]
	NullableOptionalString dm.Optional[dm.Nullable[string]]
	NullableStruct         dm.Nullable[SimpleStruct]
	OptionalStruct         dm.Optional[SimpleStruct]
	NullableOptionalStruct dm.Optional[dm.Nullable[SimpleStruct]]
	NullableList           dm.Nullable[[]SimpleEnum]
	OptionalList           dm.Optional[[]SimpleEnum]
	NullableOptionalList   dm.Optional[dm.Nullable[[]SimpleEnum]]
}

func nullablesOptionalsCases() map[string]nullablesOptionals {
	my := SimpleStruct{A: 17, B: true, C: SimpleValueB, D: []byte{1, 8, 17}, E: "something", F: 2}
	enums := []SimpleEnum{SimpleValueA, SimpleValueC}
	return map[string]nullablesOptionals{
		"non-optionals as null (line 871)": {},
		"nulls (line 838)": {
			NullableOptionalInt:    dm.Some(dm.Null[uint16]()),
			NullableOptionalString: dm.Some(dm.Null[string]()),
			NullableOptionalStruct: dm.Some(dm.Null[SimpleStruct]()),
			NullableOptionalList:   dm.Some(dm.Null[[]SimpleEnum]()),
		},
		"values (line 852)": {
			NullableInt: dm.NonNull[uint16](5), OptionalInt: dm.Some[uint16](6), NullableOptionalInt: dm.Some(dm.NonNull[uint16](7)),
			NullableString: dm.NonNull("abc"), OptionalString: dm.Some("abc"), NullableOptionalString: dm.Some(dm.NonNull("abc")),
			NullableStruct: dm.NonNull(my), OptionalStruct: dm.Some(my), NullableOptionalStruct: dm.Some(dm.NonNull(my)),
			NullableList: dm.NonNull(enums), OptionalList: dm.Some(enums), NullableOptionalList: dm.Some(dm.NonNull(enums)),
		},
	}
}

func checkNullablesOptionals(t *testing.T, name string, enc, dec codec, got func() nullablesOptionals, want nullablesOptionals) {
	t.Helper()
	if err := decode(encode(t, enc), dec); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if g := got(); !reflect.DeepEqual(g, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", name, g, want)
	}
}

// TestDataModelSerialization.cpp: NullablesOptionalsStruct (line 976)
func TestCHIPNullablesOptionalsStruct(t *testing.T) {
	for name, c := range nullablesOptionalsCases() {
		in := NullablesAndOptionalsStruct(c)
		var out NullablesAndOptionalsStruct
		checkNullablesOptionals(t, name, &in, &out, func() nullablesOptionals { return nullablesOptionals(out) }, c)
	}
}

// TestDataModelSerialization.cpp: NullablesOptionalsCommand (line 983)
func TestCHIPNullablesOptionalsCommand(t *testing.T) {
	for name, c := range nullablesOptionalsCases() {
		in := TestComplexNullableOptionalRequest(c)
		var out TestComplexNullableOptionalRequest
		checkNullablesOptionals(t, name, &in, &out, func() nullablesOptionals { return nullablesOptionals(out) }, c)
	}
}

// test_generated_cluster_objects.py: CheckData (line 17) is encode then decode, compared whole.
func checkData(t *testing.T, src string, in, out codec) {
	t.Helper()
	if err := decode(encode(t, in), out); err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("%s:\n got %+v\nwant %+v", src, out, in)
	}
}

func pySimple(a uint8) SimpleStruct {
	return SimpleStruct{A: a, B: true, C: SimpleValueA, D: []byte("1234"), E: "hello", F: 1}
}

// test_generated_cluster_objects.py: test_simple_struct (line 30)
func TestCHIPPythonSimpleStruct(t *testing.T) {
	in := pySimple(23)
	checkData(t, "test_simple_struct", &in, &SimpleStruct{})
}

// test_generated_cluster_objects.py: test_double_nested_struct_list (line 43)
func TestCHIPPythonDoubleNestedStructList(t *testing.T) {
	s := pySimple(23)
	in := NestedStructList{A: 23, B: true, C: s, D: []SimpleStruct{s, s}, E: []uint32{1, 2, 3, 4},
		F: [][]byte{[]byte("1"), []byte("2"), []byte("3")}, G: []uint8{2, 3, 4, 5}}
	checkData(t, "test_double_nested_struct_list", &in, &NestedStructList{})
}

// test_generated_cluster_objects.py: test_nullable_optional_struct (line 68), its three CheckData calls.
func TestCHIPPythonNullableOptionalStruct(t *testing.T) {
	in := NullablesAndOptionalsStruct{
		NullableInt: dm.NonNull[uint16](2), OptionalInt: dm.Some[uint16](3), NullableOptionalInt: dm.Some(dm.NonNull[uint16](4)),
		NullableString: dm.NonNull("hello1"), OptionalString: dm.Some("hello2"), NullableOptionalString: dm.Some(dm.NonNull("hello3")),
		NullableStruct: dm.NonNull(pySimple(23)), OptionalStruct: dm.Some(pySimple(24)), NullableOptionalStruct: dm.Some(dm.NonNull(pySimple(25))),
		NullableList: dm.NonNull([]SimpleEnum{SimpleValueA}), OptionalList: dm.Some([]SimpleEnum{SimpleValueA}),
		NullableOptionalList: dm.Some(dm.NonNull([]SimpleEnum{SimpleValueA})),
	}
	checkData(t, "line 89", &in, &NullablesAndOptionalsStruct{})

	in.NullableInt = dm.Null[uint16]()
	in.NullableOptionalInt = dm.Some(dm.Null[uint16]())
	in.NullableOptionalString = dm.Some(dm.Null[string]())
	in.NullableStruct = dm.Null[SimpleStruct]()
	in.NullableOptionalStruct = dm.Some(dm.Null[SimpleStruct]())
	in.NullableList = dm.Null[[]SimpleEnum]()
	in.NullableOptionalList = dm.Some(dm.Null[[]SimpleEnum]())
	checkData(t, "line 99", &in, &NullablesAndOptionalsStruct{})

	in.NullableOptionalInt = dm.Optional[dm.Nullable[uint16]]{}
	in.NullableOptionalString = dm.Optional[dm.Nullable[string]]{}
	in.NullableOptionalStruct = dm.Optional[dm.Nullable[SimpleStruct]]{}
	in.NullableOptionalList = dm.Optional[dm.Nullable[[]SimpleEnum]]{}
	checkData(t, "line 106", &in, &NullablesAndOptionalsStruct{})
}

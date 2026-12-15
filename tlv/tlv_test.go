package tlv

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"reflect"
	"strings"
	"testing"
)

// Encoding examples from the Matter Core Specification 1.6.1, A.12, Tables 127-129,
// except the implicit profile ones, which the spec has no example for.
var specVectors = []struct {
	name  string
	write func(w *Writer)
	hex   string
}{
	{"false", func(w *Writer) { w.Bool(Anonymous(), false) }, "08"},
	{"true", func(w *Writer) { w.Bool(Anonymous(), true) }, "09"},
	{"int8 42", func(w *Writer) { w.Int(Anonymous(), 42) }, "002a"},
	{"int8 -17", func(w *Writer) { w.Int(Anonymous(), -17) }, "00ef"},
	{"uint8 42", func(w *Writer) { w.Uint(Anonymous(), 42) }, "042a"},
	{"int32 -170000", func(w *Writer) { w.Int(Anonymous(), -170000) }, "02f067fdff"},
	{"int64 40000000000", func(w *Writer) { w.Int(Anonymous(), 40000000000) }, "0300902f5009000000"},
	{"utf8 Hello!", func(w *Writer) { w.String(Anonymous(), "Hello!") }, "0c0648656c6c6f21"},
	{"utf8 Tschüs", func(w *Writer) { w.String(Anonymous(), "Tschüs") }, "0c0754736368c3bc73"},
	{"octets", func(w *Writer) { w.OctetString(Anonymous(), []byte{0, 1, 2, 3, 4}) }, "10050001020304"},
	{"null", func(w *Writer) { w.Null(Anonymous()) }, "14"},
	{"float32 0", func(w *Writer) { w.Float32(Anonymous(), 0) }, "0a00000000"},
	{"float32 1/3", func(w *Writer) { w.Float32(Anonymous(), 1.0/3) }, "0aabaaaa3e"},
	{"float32 17.9", func(w *Writer) { w.Float32(Anonymous(), 17.9) }, "0a33338f41"},
	{"float32 +inf", func(w *Writer) { w.Float32(Anonymous(), float32(math.Inf(1))) }, "0a0000807f"},
	{"float32 -inf", func(w *Writer) { w.Float32(Anonymous(), float32(math.Inf(-1))) }, "0a000080ff"},
	{"float64 0", func(w *Writer) { w.Float64(Anonymous(), 0) }, "0b0000000000000000"},
	{"float64 1/3", func(w *Writer) { w.Float64(Anonymous(), 1.0/3) }, "0b555555555555d53f"},
	{"float64 17.9", func(w *Writer) { w.Float64(Anonymous(), 17.9) }, "0b6666666666e63140"},
	{"float64 +inf", func(w *Writer) { w.Float64(Anonymous(), math.Inf(1)) }, "0b000000000000f07f"},
	{"float64 -inf", func(w *Writer) { w.Float64(Anonymous(), math.Inf(-1)) }, "0b000000000000f0ff"},
	{"empty struct", func(w *Writer) { w.StartStruct(Anonymous()); w.End() }, "1518"},
	{"empty array", func(w *Writer) { w.StartArray(Anonymous()); w.End() }, "1618"},
	{"empty list", func(w *Writer) { w.StartList(Anonymous()); w.End() }, "1718"},
	{"struct {0 = 42, 1 = -17}", func(w *Writer) {
		w.StartStruct(Anonymous())
		w.Int(Context(0), 42)
		w.Int(Context(1), -17)
		w.End()
	}, "1520002a2001ef18"},
	{"array [0..4]", func(w *Writer) {
		w.StartArray(Anonymous())
		for i := range int64(5) {
			w.Int(Anonymous(), i)
		}
		w.End()
	}, "160000000100020003000418"},
	{"list [[1, 0 = 42, 2, 3, 0 = -17]]", func(w *Writer) {
		w.StartList(Anonymous())
		w.Int(Anonymous(), 1)
		w.Int(Context(0), 42)
		w.Int(Anonymous(), 2)
		w.Int(Anonymous(), 3)
		w.Int(Context(0), -17)
		w.End()
	}, "17000120002a000200032000ef18"},
	{"array [42, -170000, {}, 17.9, Hello!]", func(w *Writer) {
		w.StartArray(Anonymous())
		w.Int(Anonymous(), 42)
		w.Int(Anonymous(), -170000)
		w.StartStruct(Anonymous())
		w.End()
		w.Float32(Anonymous(), 17.9)
		w.String(Anonymous(), "Hello!")
		w.End()
	}, "16002a02f067fdff15180a33338f410c0648656c6c6f2118"},
	{"anonymous uint 42", func(w *Writer) { w.Uint(Anonymous(), 42) }, "042a"},
	{"context tag 1", func(w *Writer) { w.StartStruct(Anonymous()); w.Uint(Context(1), 42); w.End() }, "1524012a18"},
	{"common profile 2-byte", func(w *Writer) { w.Uint(CommonProfile(1), 42) }, "4401002a"},
	{"common profile 4-byte", func(w *Writer) { w.Uint(CommonProfile(100000), 42) }, "64a08601002a"},
	{"fully qualified 6-byte", func(w *Writer) { w.Uint(FullyQualified(0xFFF1, 0xDEED, 1), 42) }, "c4f1ffedde01002a"},
	{"fully qualified 8-byte", func(w *Writer) { w.Uint(FullyQualified(0xFFF1, 0xDEED, 0xAA55FEED), 42) }, "e4f1ffeddeedfe55aa2a"},
	{"struct with fully qualified tags", func(w *Writer) {
		w.StartStruct(FullyQualified(0xFFF1, 0xDEED, 1))
		w.Uint(FullyQualified(0xFFF1, 0xDEED, 0xAA55), 42)
		w.End()
	}, "d5f1ffedde0100c4f1ffedde55aa2a18"},
	// Not in the spec tables; checked against the reference codec by make contract.
	{"implicit profile 2-byte", func(w *Writer) { w.Uint(ImplicitProfile(1), 42) }, "8401002a"},
	{"implicit profile 4-byte", func(w *Writer) { w.Uint(ImplicitProfile(0xAA55FEED), 42) }, "a4edfe55aa2a"},
}

// The spec's example of a wider-than-needed integer (Table 127); our Writer picks
// the smallest width, so only decoding is checked.
func TestSpecWideIntDecodes(t *testing.T) {
	vals, err := Decode([]byte{0x01, 0x2a, 0x00})
	if err != nil || len(vals) != 1 || vals[0].Kind != KindInt || vals[0].Int != 42 {
		t.Errorf("01 2a 00: got %v %v", vals, err)
	}
}

func TestSpecVectorsEncode(t *testing.T) {
	for _, v := range specVectors {
		w := NewWriter()
		v.write(w)
		got, err := w.Bytes()
		if err != nil {
			t.Errorf("%s: %v", v.name, err)
			continue
		}
		if hex.EncodeToString(got) != v.hex {
			t.Errorf("%s: got %x, want %s", v.name, got, v.hex)
		}
	}
}

func TestSpecVectorsRoundTrip(t *testing.T) {
	for _, v := range specVectors {
		b, _ := hex.DecodeString(v.hex)
		vals, err := Decode(b)
		if err != nil {
			t.Errorf("%s: decode: %v", v.name, err)
			continue
		}
		again, err := Encode(vals)
		if err != nil {
			t.Errorf("%s: encode: %v", v.name, err)
			continue
		}
		if !bytes.Equal(again, b) {
			t.Errorf("%s: round trip %x, want %x", v.name, again, b)
		}
	}
}

func TestDecodeString(t *testing.T) {
	b, _ := hex.DecodeString("1520002a2001ef18")
	vals, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := vals[0].String(); got != "{0 = 42, 1 = -17}" {
		t.Errorf("got %s", got)
	}
}

func TestReaderSkipsUnenteredContainers(t *testing.T) {
	w := NewWriter()
	w.StartStruct(Anonymous())
	w.StartList(Context(0))
	w.Uint(Context(1), 7)
	w.StartArray(Context(2))
	w.Uint(Anonymous(), 1)
	w.End()
	w.End()
	w.String(Context(3), "after")
	w.End()
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	r := NewReader(b)
	must(t, r.Next())
	must(t, r.Enter())
	must(t, r.Next()) // list, not entered
	must(t, r.Next())
	if s, err := r.String(); err != nil || s != "after" || r.Tag() != Context(3) {
		t.Fatalf("got %q %v tag %v", s, err, r.Tag())
	}
	if err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF at end of struct, got %v", err)
	}
	must(t, r.Exit())
	if err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF at end of payload, got %v", err)
	}
}

func TestWriterRejectsBadTags(t *testing.T) {
	cases := map[string]func(w *Writer){
		"context at top level":   func(w *Writer) { w.Uint(Context(1), 1) },
		"anonymous in struct":    func(w *Writer) { w.StartStruct(Anonymous()); w.Uint(Anonymous(), 1); w.End() },
		"tagged member of array": func(w *Writer) { w.StartArray(Anonymous()); w.Uint(Context(1), 1); w.End() },
		"end without container":  func(w *Writer) { w.End() },
		"container left open":    func(w *Writer) { w.StartStruct(Anonymous()) },
	}
	for name, f := range cases {
		w := NewWriter()
		f(w)
		if _, err := w.Bytes(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestReaderRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"truncated int":            "01",
		"truncated string":         "0c05414243",
		"huge string length":       "0fffffffffffffffff41",
		"open struct":              "15",
		"end at top level":         "18",
		"tagged end":               "3818",
		"reserved type":            "19",
		"context tag at top level": "2401",
		"anonymous in struct":      "15040118",
		"invalid utf8":             "0c01ff",
	}
	for name, h := range cases {
		b, _ := hex.DecodeString(h)
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestReaderDepthLimit(t *testing.T) {
	b := bytes.Repeat([]byte{typeArray}, MaxDepth+1)
	b = append(b, bytes.Repeat([]byte{typeEndOfCont}, MaxDepth+1)...)
	if _, err := Decode(b); !errors.Is(err, ErrTooDeep) {
		t.Errorf("got %v, want ErrTooDeep", err)
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range specVectors {
		b, _ := hex.DecodeString(v.hex)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		vals, err := Decode(b)
		if err != nil {
			return
		}
		enc, err := Encode(vals)
		if errors.Is(err, ErrInvalid) && hasTrailingNul(vals) {
			return // readers accept it, writers must not send it (spec A.11.2)
		}
		if err != nil {
			t.Fatalf("decoded but cannot encode: %v\n%s", err, dump(vals))
		}
		again, err := Decode(enc)
		if err != nil {
			t.Fatalf("re-decode: %v", err)
		}
		if !equalValues(vals, again) {
			t.Fatalf("round trip changed values:\n%s\n%s", dump(vals), dump(again))
		}
	})
}

func hasTrailingNul(vals []Value) bool {
	for _, v := range vals {
		if v.Kind == KindString && strings.HasSuffix(v.Str, "\x00") || hasTrailingNul(v.Children) {
			return true
		}
	}
	return false
}

func equalValues(a, b []Value) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if math.IsNaN(x.Float) && math.IsNaN(y.Float) {
			x.Float, y.Float = 0, 0
		}
		xc, yc := x.Children, y.Children
		x.Children, y.Children = nil, nil
		if len(x.Bytes) == 0 && len(y.Bytes) == 0 {
			x.Bytes, y.Bytes = nil, nil
		}
		if !reflect.DeepEqual(x, y) || !equalValues(xc, yc) {
			return false
		}
	}
	return true
}

func dump(vals []Value) string {
	s := make([]string, len(vals))
	for i, v := range vals {
		s[i] = v.String()
	}
	return strings.Join(s, ", ")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Findings of the first review, kept as regression tests.
func TestReaderErrorsAreSticky(t *testing.T) {
	b, _ := hex.DecodeString("1624010818") // context tag inside an array
	r := NewReader(b)
	must(t, r.Next())
	must(t, r.Enter())
	if err := r.Next(); !errors.Is(err, ErrBadTag) {
		t.Fatalf("got %v, want ErrBadTag", err)
	}
	if err := r.Next(); !errors.Is(err, ErrBadTag) {
		t.Fatalf("retry got %v, want ErrBadTag again", err)
	}
	if r.Kind() != KindInvalid {
		t.Errorf("kind %v after error", r.Kind())
	}

	r = NewReader([]byte{0x01, 0x05}) // truncated int16
	if err := r.Next(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("got %v", err)
	}
	if _, err := r.Int(); err == nil {
		t.Error("Int after a truncated element returned no error")
	}
}

func TestDuplicateStructTags(t *testing.T) {
	w := NewWriter()
	w.StartStruct(Anonymous())
	w.Uint(Context(1), 1)
	w.Uint(Context(1), 2)
	w.End()
	if _, err := w.Bytes(); !errors.Is(err, ErrBadTag) {
		t.Errorf("writer: got %v, want ErrBadTag", err)
	}
	b, _ := hex.DecodeString("1524010124010218")
	if _, err := Decode(b); !errors.Is(err, ErrBadTag) {
		t.Errorf("reader: got %v, want ErrBadTag", err)
	}
	// Lists may repeat tags.
	w = NewWriter()
	w.StartList(Anonymous())
	w.Uint(Context(1), 1)
	w.Uint(Context(1), 2)
	w.End()
	if _, err := w.Bytes(); err != nil {
		t.Errorf("list: %v", err)
	}
}

func TestWriterRejectsInvalidInput(t *testing.T) {
	w := NewWriter()
	w.String(Anonymous(), "\xff")
	if _, err := w.Bytes(); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid UTF-8: got %v", err)
	}
	w = NewWriter()
	w.Uint(Tag{Kind: 99}, 1)
	if _, err := w.Bytes(); !errors.Is(err, ErrBadTag) {
		t.Errorf("unknown tag kind: got %v", err)
	}
	if _, err := Encode([]Value{{Uint: 5}}); !errors.Is(err, ErrType) {
		t.Errorf("value without kind: got %v", err)
	}
}

func TestFullyQualifiedZeroIsCommonProfile(t *testing.T) {
	w := NewWriter()
	w.Uint(FullyQualified(0, 0, 1), 42)
	got, err := w.Bytes()
	must(t, err)
	if hex.EncodeToString(got) != "4401002a" {
		t.Errorf("got %x, want the common profile form", got)
	}
	vals, err := Decode([]byte{0xc4, 0, 0, 0, 0, 1, 0, 0x2a})
	must(t, err)
	if vals[0].Tag != CommonProfile(1) {
		t.Errorf("tag %v, want common:1", vals[0].Tag)
	}
}

func TestDecodeLimitsAndCopies(t *testing.T) {
	if _, err := Decode(bytes.Repeat([]byte{typeFalse}, MaxDecodeElements+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v, want ErrTooLarge", err)
	}
	b := []byte{0x10, 0x02, 0xaa, 0xbb}
	vals, err := Decode(b)
	must(t, err)
	b[2] = 0
	if vals[0].Bytes[0] != 0xaa {
		t.Error("decoded bytes alias the input")
	}
}

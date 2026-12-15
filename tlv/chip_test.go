package tlv

// Ports of the connectedhomeip TLV unit tests (src/lib/core/tests/TestTLV.cpp)
// at commit 3e201930b3019c69194a6cc46f3505584dffdde0; CONFORMANCE.md lists every test.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
)

// TestProfile_1 = 0xAABBCCDD is written fully qualified; TestProfile_2 is the
// implicit profile of every reader and writer in TestTLV.cpp.
func tp1(n uint32) Tag { return FullyQualified(0xAABB, 0xCCDD, n) }
func tp2(n uint32) Tag { return ImplicitProfile(n) }

// hx decodes hex with optional spaces.
func hx(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestTLV.cpp: sLargeString (line 61)
const largeString = "START..." +
	"!123456789ABCDEF@123456789ABCDEF#123456789ABCDEF$123456789ABCDEF%123456789ABCDEF^123456789ABCDEF&123456789ABCDEF*123456789ABCDEF" +
	"01234567(9ABCDEF01234567)9ABCDEF01234567-9ABCDEF01234567=9ABCDEF01234567[9ABCDEF01234567]9ABCDEF01234567;9ABCDEF01234567'9ABCDEF" +
	"...END"

// TestTLV.cpp: Encoding1 (line 293)
var encoding1 = []byte{
	0xD5, 0xBB, 0xAA, 0xDD, 0xCC, 0x01, 0x00, 0xC9, 0xBB, 0xAA, 0xDD, 0xCC, 0x02, 0x00, 0x88, 0x02,
	0x00, 0x36, 0x00, 0x00, 0x2A, 0x00, 0xEF, 0x02, 0xF0, 0x67, 0xFD, 0xFF, 0x07, 0x00, 0x90, 0x2F,
	0x50, 0x09, 0x00, 0x00, 0x00, 0x15, 0x18, 0x17, 0xD4, 0xBB, 0xAA, 0xDD, 0xCC, 0x11, 0x00, 0xB4,
	0xA0, 0xBB, 0x0D, 0x00, 0x14, 0xB5, 0x00, 0x28, 0x6B, 0xEE, 0x6D, 0x70, 0x11, 0x01, 0x00, 0x0E,
	0x01, 0x53, 0x54, 0x41, 0x52, 0x54, 0x2E, 0x2E, 0x2E, 0x21, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x40, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x23, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x24, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x25, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x5E, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x26, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x2A, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x28, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x29, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x2D, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x3D, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x5B, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x5D, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x3B, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x27, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x2E, 0x2E, 0x2E, 0x45, 0x4E, 0x44, 0x18,
	0x18, 0x18, 0xCC, 0xBB, 0xAA, 0xDD, 0xCC, 0x05, 0x00, 0x0E, 0x54, 0x68, 0x69, 0x73, 0x20, 0x69,
	0x73, 0x20, 0x61, 0x20, 0x74, 0x65, 0x73, 0x74, 0x8A, 0xFF, 0xFF, 0x33, 0x33, 0x8F, 0x41, 0xAB,
	0x00, 0x00, 0x01, 0x00, 0x66, 0x66, 0x66, 0x66, 0x66, 0xE6, 0x31, 0x40, 0x18,
}

// TestTLV.cpp: Encoding2 (line 1899), also DeletedEncoding5 (line 2190)
var encoding2 = hx("d5bbaaddcc0100 c9bbaaddcc0200 880200 18 950100 880200 c9bbaaddcc0200 18")

// TestTLV.cpp: Encoding3 (line 2043), also AppendedEncoding4 (line 2114)
var encoding3 = hx("d5bbaaddcc0100 880200 18")

// TestTLV.cpp: AppendedEncoding2 (line 1913), byte for byte the same as Encoding5 (line 2166)
var appendedEncoding2 = hx("d5bbaaddcc0100 c9bbaaddcc0200 880200 c8bbaaddcc0200 890200" +
	" d5bbaaddcc0100 c9bbaaddcc0200 880200 18 950100 880200 c9bbaaddcc0200 18 18" +
	" 950100 880200 c9bbaaddcc0200 18")

// TestTLV.cpp: AppendedEncoding3 (line 2051)
var appendedEncoding3 = hx("d5bbaaddcc0100 880200 890200 18")

// TestTLV.cpp: sIdentifyResponseBuf (line 3104)
var identifyResponse = hx("d500000e000100 25005a23 240107 240205 2503221e" +
	" 2c0410 30344141303141433233313430304c50 2c0906 312e347263 35 240c01 18")

// TestTLV.cpp: WriteEncoding1 (line 572), with our Writer.
func writeEncoding1(w *Writer) {
	w.StartStruct(tp1(1))
	w.Bool(tp1(2), true)
	w.Bool(tp2(2), false)
	w.StartArray(Context(0))
	w.Int(Anonymous(), 42)
	w.Int(Anonymous(), -17)
	w.Int(Anonymous(), -170000)
	w.Uint(Anonymous(), 40000000000)
	w.StartStruct(Anonymous())
	w.End()
	w.StartList(Anonymous())
	w.Null(tp1(17))
	w.Null(tp2(900000))
	w.Null(Anonymous())
	w.StartStruct(tp2(4000000000))
	w.String(CommonProfile(70000), largeString)
	w.End()
	w.End()
	w.End()
	w.String(tp1(5), "This is a test")
	w.Float32(tp2(65535), 17.9)
	w.Float64(tp2(65536), 17.9)
	w.End()
}

// TestTLV.cpp: ReadEncoding1 (line 692), as a value tree.
func encoding1Values() []Value {
	return []Value{{Tag: tp1(1), Kind: KindStruct, Children: []Value{
		{Tag: tp1(2), Kind: KindBool, Bool: true},
		{Tag: tp2(2), Kind: KindBool},
		{Tag: Context(0), Kind: KindArray, Children: []Value{
			{Kind: KindInt, Int: 42},
			{Kind: KindInt, Int: -17},
			{Kind: KindInt, Int: -170000},
			{Kind: KindUint, Uint: 40000000000},
			{Kind: KindStruct},
			{Kind: KindList, Children: []Value{
				{Tag: tp1(17), Kind: KindNull},
				{Tag: tp2(900000), Kind: KindNull},
				{Kind: KindNull},
				{Tag: tp2(4000000000), Kind: KindStruct, Children: []Value{
					{Tag: CommonProfile(70000), Kind: KindString, Str: largeString},
				}},
			}},
		}},
		{Tag: tp1(5), Kind: KindString, Str: "This is a test"},
		{Tag: tp2(65535), Kind: KindFloat, Float: float64(float32(17.9)), Float32: true},
		{Tag: tp2(65536), Kind: KindFloat, Float: 17.9},
	}}}
}

// TestTLV.cpp: WriteEncoding2 (line 815)
func writeEncoding2(w *Writer) {
	w.StartStruct(tp1(1))
	w.Bool(tp1(2), true)
	w.Bool(tp2(2), false)
	w.End()
	w.StartStruct(tp2(1))
	w.Bool(tp2(2), false)
	w.Bool(tp1(2), true)
	w.End()
}

var encoding2Values = []Value{
	{Tag: tp1(1), Kind: KindStruct, Children: []Value{{Tag: tp1(2), Kind: KindBool, Bool: true}, {Tag: tp2(2), Kind: KindBool}}},
	{Tag: tp2(1), Kind: KindStruct, Children: []Value{{Tag: tp2(2), Kind: KindBool}, {Tag: tp1(2), Kind: KindBool, Bool: true}}},
}

// TestTLV.cpp: PreserveSizeWrite (line 3246) with preserveSize; the test checks
// only the length (105), these bytes follow the writer's width for each Put.
var preserveSize = hx("e3bbaaddcc00286bee 00902f5009000000" + // int64 40000000000, FQ 8-byte tag
	" e1bbaaddcc00286bee 3930" + // int16 12345
	" eabbaaddcc00286bee 0000803f" + // float32 1.0
	" d5bbaaddcc0100 3600" +
	" 042a 052a00 062a000000 0700902f5009000000" +
	" 00ef 01efff 02f067fdff 03f067fdffffffffff" +
	" 05ffff 01ff7f 0300902f5009000000 18 18")

var preserveSizeValues = []Value{
	{Tag: tp1(4000000000), Kind: KindInt, Int: 40000000000},
	{Tag: tp1(4000000000), Kind: KindInt, Int: 12345},
	{Tag: tp1(4000000000), Kind: KindFloat, Float: 1, Float32: true},
	{Tag: tp1(1), Kind: KindStruct, Children: []Value{{Tag: Context(0), Kind: KindArray, Children: []Value{
		{Kind: KindUint, Uint: 42}, {Kind: KindUint, Uint: 42}, {Kind: KindUint, Uint: 42}, {Kind: KindUint, Uint: 40000000000},
		{Kind: KindInt, Int: -17}, {Kind: KindInt, Int: -17}, {Kind: KindInt, Int: -170000}, {Kind: KindInt, Int: -170000},
		{Kind: KindUint, Uint: 65535}, {Kind: KindInt, Int: 32767}, {Kind: KindInt, Int: 40000000000},
	}}}},
}

// chipCase is one official byte-level case: in decodes to want (or fails with
// err); write, when set, must produce in exactly.
type chipCase struct {
	src       string
	name      string
	in        []byte
	write     func(w *Writer)
	writeErr  error // our Writer refuses what write does
	want      []Value
	err       error
	canonical bool // in uses the smallest widths, so Encode(want) == in
}

func runChipCases(t *testing.T, cases []chipCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.write != nil {
				w := NewWriter()
				c.write(w)
				got, err := w.Bytes()
				switch {
				case c.writeErr != nil:
					if !errors.Is(err, c.writeErr) {
						t.Errorf("%s: writer: got %v, want %v", c.src, err, c.writeErr)
					}
				case err != nil:
					t.Errorf("%s: writer: %v", c.src, err)
				case !bytes.Equal(got, c.in):
					t.Errorf("%s: writer:\n got %x\nwant %x", c.src, got, c.in)
				}
			}
			vals, err := Decode(c.in)
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Errorf("%s: decode: got %v, want %v", c.src, err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: decode: %v", c.src, err)
			}
			if c.want != nil && !equalValues(vals, c.want) {
				t.Errorf("%s: decode:\n got %s\nwant %s", c.src, dump(vals), dump(c.want))
			}
			enc, err := Encode(vals)
			if err != nil {
				t.Fatalf("%s: encode: %v", c.src, err)
			}
			if c.canonical && !bytes.Equal(enc, c.in) {
				t.Errorf("%s: re-encode:\n got %x\nwant %x", c.src, enc, c.in)
			}
			again, err := Decode(enc)
			if err != nil || !equalValues(again, vals) {
				t.Errorf("%s: value round trip: %v\n%s", c.src, err, dump(again))
			}
		})
	}
}

func TestCHIPEncodings(t *testing.T) {
	if len(preserveSize) != 105 { // TestTLVWriterPreserveSize: EXPECT_EQ(encodedLen, 105u)
		t.Fatalf("preserveSize is %d bytes, want 105", len(preserveSize))
	}
	runChipCases(t, []chipCase{
		{
			src: "TestTLV.cpp: CheckSimpleWriteRead (line 1557)", name: "CheckSimpleWriteRead/Encoding1",
			in: encoding1, write: writeEncoding1, want: encoding1Values(), canonical: true,
		},
		{
			// Same bytes; the packet buffer and chained-buffer backing stores have no equivalent.
			src: "TestTLV.cpp: CheckPacketBuffer (line 2248), CheckBufferOverflow (line 2999)", name: "CheckPacketBuffer/Encoding1",
			in: encoding1, want: encoding1Values(), canonical: true,
		},
		{
			// CopyContainer re-emits a decoded container: Encode(Decode(Encoding1)) is Encoding1.
			src: "TestTLV.cpp: CheckTLVWriter/TestTLVWriterCopyContainer (line 3136)", name: "CheckTLVWriter/CopyContainer",
			in: encoding1, want: encoding1Values(), canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckTLVReader/TestTLVReaderDup (line 3501)", name: "CheckTLVReader/Dup",
			in: encoding1, want: encoding1Values(), canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckTLVUtilities (line 1782), WriteEncoding2 (line 815)", name: "CheckTLVUtilities/Encoding2",
			in: encoding2, write: writeEncoding2, want: encoding2Values, canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckCHIPUpdater/WriteDeleteReadTest DeletedEncoding5 (line 2190)", name: "CheckCHIPUpdater/DeletedEncoding5",
			in: encoding2, want: encoding2Values, canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckCHIPUpdater/WriteAppendReadTest1 Encoding3 (line 2043)", name: "CheckCHIPUpdater/Encoding3",
			in: encoding3,
			write: func(w *Writer) {
				w.StartStruct(tp1(1))
				w.Bool(tp2(2), false)
				w.End()
			},
			want:      []Value{{Tag: tp1(1), Kind: KindStruct, Children: []Value{{Tag: tp2(2), Kind: KindBool}}}},
			canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckCHIPUpdater/AppendReadTest AppendedEncoding4 (line 2114)", name: "CheckCHIPUpdater/AppendedEncoding4",
			in: encoding3, canonical: true,
		},
		// Deliberate difference: CHIP reads and writes structures with repeated member
		// tags; we reject them (spec A.5.1, tags within a structure are unique).
		{
			src: "TestTLV.cpp: CheckCHIPUpdater/WriteAppendReadTest0 AppendedEncoding2 (line 1913)", name: "CheckCHIPUpdater/AppendedEncoding2",
			in: appendedEncoding2, err: ErrBadTag,
		},
		{
			src: "TestTLV.cpp: CheckCHIPUpdater/WriteAppendReadTest1 AppendedEncoding3 (line 2051)", name: "CheckCHIPUpdater/AppendedEncoding3",
			in: appendedEncoding3, err: ErrBadTag,
		},
		{
			src: "TestTLV.cpp: CheckDataMacro WriteEncoding5 / Encoding5_DataMacro (line 1724)", name: "CheckDataMacro/Encoding5",
			in: appendedEncoding2, err: ErrBadTag, writeErr: ErrBadTag,
			write: func(w *Writer) { // WriteEncoding5 (line 915)
				w.StartStruct(tp1(1))
				w.Bool(tp1(2), true)
				w.Bool(tp2(2), false)
				w.Bool(tp1(2), false)
				w.Bool(tp2(2), true)
				w.End()
			},
		},
		{
			src: "TestTLV.cpp: CheckTLVWriter/TestTLVWriterCopyElement (line 3182)", name: "CheckTLVWriter/CopyElement",
			in: cat([]byte{typeStruct}, encoding1, encoding1, encoding1, []byte{typeEndOfCont}), err: ErrBadTag, writeErr: ErrBadTag,
			write: func(w *Writer) {
				w.StartStruct(Anonymous())
				for range 3 {
					writeEncoding1(w)
				}
				w.End()
			},
		},
		{
			src: "TestTLV.cpp: CheckStrictAliasing (line 3118)", name: "CheckStrictAliasing/IdentifyResponse",
			in: identifyResponse, canonical: true,
			want: []Value{{Tag: FullyQualified(0x0000, 0x000E, 1), Kind: KindStruct, Children: []Value{
				{Tag: Context(0), Kind: KindUint, Uint: 0x235A},
				{Tag: Context(1), Kind: KindUint, Uint: 7},
				{Tag: Context(2), Kind: KindUint, Uint: 5},
				{Tag: Context(3), Kind: KindUint, Uint: 0x1E22},
				{Tag: Context(4), Kind: KindString, Str: "04AA01AC231400LP"},
				{Tag: Context(9), Kind: KindString, Str: "1.4rc5"},
				{Tag: Context(12), Kind: KindUint, Uint: 1},
			}}},
		},
		{
			// Our Writer always picks the smallest width, so only decoding is compared byte for byte.
			src:  "TestTLV.cpp: CheckTLVWriter/TestTLVWriterPreserveSize (line 3318), CheckTLVReader/TestTLVReaderInPractice (line 3781)",
			name: "CheckTLVWriter/PreserveSize", in: preserveSize, want: preserveSizeValues,
		},
		{
			src: "TestTLV.cpp: CheckTLVWriter/TestTLVEmptyString (line 3384)", name: "CheckTLVWriter/EmptyString",
			in: hx("0c00"), write: func(w *Writer) { w.String(Anonymous(), "") },
			want: []Value{{Kind: KindString}}, canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckOctetStringPrettyPrinter (line 1701)", name: "CheckOctetStringPrettyPrinter/Encoding",
			in:    hx("50 0000 08 62fa823359acfaa9"),
			write: func(w *Writer) { w.OctetString(CommonProfile(0), hx("62fa823359acfaa9")) },
			want:  []Value{{Tag: CommonProfile(0), Kind: KindBytes, Bytes: hx("62fa823359acfaa9")}}, canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckGetBytesWrittenSince (line 3039)", name: "CheckGetBytesWrittenSince/Encoding",
			in: hx("0401 0402 0403"),
			write: func(w *Writer) {
				for i := range uint64(3) {
					w.Uint(Anonymous(), i+1)
				}
			},
			canonical: true,
		},
		{
			src: "TestTLV.cpp: CheckGetStringView (line 4523)", name: "CheckGetStringView/TwoByteLength",
			in: hx("4d 0000 0200 6162"), want: []Value{{Tag: CommonProfile(0), Kind: KindString, Str: "ab"}},
		},
		{
			src: "TestTLV.cpp: CheckGetStringView (line 4523)", name: "CheckGetStringView/BogusLength",
			in: hx("4d 0000 0300 6162"), err: ErrTruncated,
		},
		{
			src: "TestTLV.cpp: CheckGetByteView (line 4613)", name: "CheckGetByteView/TwoByteLength",
			in: hx("51 0000 0200 0102"), want: []Value{{Tag: CommonProfile(0), Kind: KindBytes, Bytes: []byte{1, 2}}},
		},
		{
			src: "TestTLV.cpp: CheckGetByteView (line 4613)", name: "CheckGetByteView/BogusLength",
			in: hx("51 0000 0300 0102"), err: ErrTruncated,
		},
	})
}

// TestTLV.cpp: CheckTLVUtilities (line 1782) Find and Count, and CheckTLVEmptyFind
// (line 1875); the Utilities API has no equivalent, so they run over Decode's tree.
func TestCHIPUtilities(t *testing.T) {
	var count func([]Value) int
	count = func(vs []Value) int {
		n := len(vs)
		for _, v := range vs {
			n += count(v.Children)
		}
		return n
	}
	var find func([]Value, Tag) *Value
	find = func(vs []Value, tag Tag) *Value {
		for i := range vs {
			if vs[i].Tag == tag {
				return &vs[i]
			}
			if f := find(vs[i].Children, tag); f != nil {
				return f
			}
		}
		return nil
	}
	vals, err := Decode(encoding1)
	must(t, err)
	if n := count(vals); n != 18 {
		t.Errorf("Count: %d elements, want 18", n)
	}
	if find(vals, tp2(65536)) == nil || find(vals, tp1(1)) == nil {
		t.Error("Find: present tag not found")
	}
	if find(vals, tp2(1024)) != nil {
		t.Error("Find: absent tag found")
	}

	// WriteEmptyEncoding (line 667)
	w := NewWriter()
	w.StartStruct(tp1(1))
	w.StartArray(tp1(256))
	w.End()
	w.End()
	b, err := w.Bytes()
	must(t, err)
	vals, err = Decode(b)
	must(t, err)
	if f := find(vals, tp1(256)); f == nil || f.Kind != KindArray || len(f.Children) != 0 {
		t.Errorf("empty container: got %v", f)
	}
}

// TestTLV.cpp: TestIntMinMax (line 1593). The typed narrowing getters have no
// equivalent (Int and Uint return 64 bits); kinds, values and widths are checked.
func TestCHIPIntMinMax(t *testing.T) {
	w := NewWriter()
	w.StartArray(ImplicitProfile(1)) // ProfileTag(TestProfile_3, 1), TestProfile_3 implicit
	ints := []int64{math.MinInt8, math.MaxInt8, math.MinInt16, math.MaxInt16, math.MinInt32, math.MaxInt32, math.MinInt64, math.MaxInt64}
	uints := []uint64{math.MaxUint8, math.MaxUint16, math.MaxUint32, math.MaxUint64}
	for _, v := range ints {
		w.Int(Anonymous(), v)
	}
	for _, v := range uints {
		w.Uint(Anonymous(), v)
	}
	w.End()
	b, err := w.Bytes()
	must(t, err)

	// Each value in the narrowest width that holds it, as CHIP's Put does.
	want := hx("960100 0080 007f 010080 01ff7f 0200000080 02ffffff7f 030000000000000080 03ffffffffffffff7f" +
		" 04ff 05ffff 06ffffffff 07ffffffffffffffff 18")
	if !bytes.Equal(b, want) {
		t.Errorf("got %x\nwant %x", b, want)
	}

	r := NewReader(b)
	must(t, r.Next())
	if r.Kind() != KindArray || r.Tag() != ImplicitProfile(1) {
		t.Fatalf("got %v %v", r.Kind(), r.Tag())
	}
	must(t, r.Enter())
	for _, v := range ints {
		must(t, r.Next())
		if got, err := r.Int(); err != nil || got != v {
			t.Errorf("Int: got %d %v, want %d", got, err, v)
		}
		if _, err := r.Uint(); !errors.Is(err, ErrType) {
			t.Errorf("Uint on a signed integer: got %v, want ErrType", err)
		}
	}
	for _, v := range uints {
		must(t, r.Next())
		if got, err := r.Uint(); err != nil || got != v {
			t.Errorf("Uint: got %d %v, want %d", got, err, v)
		}
		if _, err := r.Int(); !errors.Is(err, ErrType) {
			t.Errorf("Int on an unsigned integer: got %v, want ErrType", err)
		}
	}
	if err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("end of array: got %v", err)
	}
	must(t, r.Exit())
}

// TestTLV.cpp: CheckTLVBasics/TestItems (line 3943) and TestContainers (line 4030).
func TestCHIPBasics(t *testing.T) {
	w := NewWriter()
	w.StartArray(Anonymous())
	w.Bool(Anonymous(), true)
	for _, v := range []int64{-1, -2, -3, -4} {
		w.Int(Anonymous(), v)
	}
	w.Float32(Anonymous(), -5.5)
	w.Float64(Anonymous(), -math.Pi)
	w.End()
	w.StartArray(Anonymous())
	w.Bool(Anonymous(), false)
	for _, v := range []int64{1, 2, 3, 4} {
		w.Int(Anonymous(), v)
	}
	for _, v := range []uint64{5, 6, 7, 8} {
		w.Uint(Anonymous(), v)
	}
	w.Float32(Anonymous(), 9.9)
	w.Float64(Anonymous(), math.Pi)
	w.End()
	w.StartArray(Anonymous())
	w.End()
	w.StartStruct(Anonymous())
	w.End()
	b, err := w.Bytes()
	must(t, err)
	vals, err := Decode(b)
	must(t, err)
	want := []Value{
		{Kind: KindArray, Children: []Value{
			{Kind: KindBool, Bool: true}, {Kind: KindInt, Int: -1}, {Kind: KindInt, Int: -2}, {Kind: KindInt, Int: -3}, {Kind: KindInt, Int: -4},
			{Kind: KindFloat, Float: -5.5, Float32: true}, {Kind: KindFloat, Float: -math.Pi},
		}},
		{Kind: KindArray, Children: []Value{
			{Kind: KindBool}, {Kind: KindInt, Int: 1}, {Kind: KindInt, Int: 2}, {Kind: KindInt, Int: 3}, {Kind: KindInt, Int: 4},
			{Kind: KindUint, Uint: 5}, {Kind: KindUint, Uint: 6}, {Kind: KindUint, Uint: 7}, {Kind: KindUint, Uint: 8},
			{Kind: KindFloat, Float: float64(float32(9.9)), Float32: true}, {Kind: KindFloat, Float: math.Pi},
		}},
		{Kind: KindArray},
		{Kind: KindStruct},
	}
	if !equalValues(vals, want) {
		t.Errorf("got %s\nwant %s", dump(vals), dump(want))
	}
}

// String and octet string round trips under a fully qualified tag:
// CheckTLVPutStringF (line 2625), CheckTLVPutStringSpan (line 2655),
// CheckTLVByteSpan (line 2769), CheckTLVCharSpan (line 2800).
func TestCHIPStringRoundTrips(t *testing.T) {
	strs := []string{
		"Sample string 1", // CheckTLVPutStringF
		"Sample string",   // CheckTLVPutStringSpan
		// CheckTLVCharSpan: CHIP's Get(CharSpan) cuts at IS1 (0x1F), a data model
		// convention; the TLV element itself carries the whole string.
		"This is a test case #0",
		"This is a test case #1\x1fTest Localized String Identifier",
		"This is a test case #2 \x1fabc\x1fdef",
		"This is a test case #3\x1f",
		"Thé\x1f",
		"\x1f abc \x1f def",
		"",
		"Post empty",
	}
	for _, s := range strs {
		w := NewWriter()
		w.String(tp1(1), s)
		b, err := w.Bytes()
		must(t, err)
		r := NewReader(b)
		must(t, r.Next())
		if got, err := r.String(); err != nil || got != s || r.Tag() != tp1(1) {
			t.Errorf("%q: got %q %v tag %v", s, got, err, r.Tag())
		}
	}
	// CheckTLVByteSpan
	w := NewWriter()
	w.OctetString(tp1(1), []byte{0, 1, 2, 3, 4, 5})
	b, err := w.Bytes()
	must(t, err)
	r := NewReader(b)
	must(t, r.Next())
	if got, err := r.OctetString(); err != nil || !bytes.Equal(got, []byte{0, 1, 2, 3, 4, 5}) {
		t.Errorf("bytes: got %x %v", got, err)
	}
}

// TestTLV.cpp: CheckTLVPutStringSpan (line 2655), the string longer than 32 bits.
// CHIP returns an error there; the spec allows 8-octet lengths (A.9, A.11.2), so we use one.
func TestCHIPPutStringSpanTooLong(t *testing.T) {
	for n, want := range map[uint64]int{255: 1, 256: 2, 65536: 4, 1<<32 - 1: 4, 1 << 32: 8} {
		if got := lengthWidth(n); got != want {
			t.Errorf("lengthWidth(%d) = %d, want %d", n, got, want)
		}
	}
}

// Truncated input and reads of the wrong type: CheckGetStringView (line 4523),
// CheckGetByteView (line 4613), CheckTLVGetLocalizedStringIdentifier (line 2855).
func TestCHIPStringViews(t *testing.T) {
	encode := func(f func(w *Writer)) []byte {
		w := NewWriter()
		f(w)
		b, err := w.Bytes()
		must(t, err)
		return b
	}
	str := encode(func(w *Writer) { w.String(CommonProfile(0), "This is a test") })
	octets := encode(func(w *Writer) { w.OctetString(CommonProfile(0), []byte("Thisisatest\x00")) })
	uint5 := encode(func(w *Writer) { w.Uint(CommonProfile(0), 5) })
	lsid := encode(func(w *Writer) { w.String(tp1(1), "This is a test case #2\x1f123\x1f3210") })

	r := NewReader(str)
	must(t, r.Next())
	if s, err := r.String(); err != nil || s != "This is a test" {
		t.Errorf("string: %q %v", s, err)
	}
	if _, err := r.OctetString(); !errors.Is(err, ErrType) {
		t.Errorf("string read as bytes: %v", err)
	}
	r = NewReader(octets)
	must(t, r.Next())
	if b, err := r.OctetString(); err != nil || string(b) != "Thisisatest\x00" {
		t.Errorf("bytes: %q %v", b, err)
	}
	if _, err := r.String(); !errors.Is(err, ErrType) {
		t.Errorf("bytes read as string: %v", err)
	}
	r = NewReader(uint5)
	must(t, r.Next())
	if _, err := r.String(); !errors.Is(err, ErrType) {
		t.Errorf("integer read as string: %v", err)
	}
	if _, err := r.OctetString(); !errors.Is(err, ErrType) {
		t.Errorf("integer read as bytes: %v", err)
	}
	for _, b := range [][]byte{str, octets, lsid} {
		r = NewReader(b[:len(b)-1])
		if err := r.Next(); !errors.Is(err, ErrTruncated) {
			t.Errorf("%x minus one byte: got %v, want ErrTruncated", b, err)
		}
		if _, err := r.String(); err == nil {
			t.Error("value readable after a truncated element")
		}
	}
}

// TestTLV.cpp: CheckTLVReader/TestTLVReaderErrorHandling (line 3628),
// TestTLVReaderTruncatedReads (line 3751), TestTLVReaderUninitialized (line 3898),
// and TestTLVReaderSkip/NextContainer (line 3473).
func TestCHIPReaderErrorHandling(t *testing.T) {
	r := NewReader(make([]byte, 2048))
	if _, err := r.Bool(); !errors.Is(err, ErrType) {
		t.Errorf("Bool before Next: %v", err)
	}
	if _, err := r.Float(); !errors.Is(err, ErrType) {
		t.Errorf("Float before Next: %v", err)
	}
	if _, err := r.Uint(); !errors.Is(err, ErrType) {
		t.Errorf("Uint before Next: %v", err)
	}
	if _, err := r.OctetString(); !errors.Is(err, ErrType) {
		t.Errorf("OctetString before Next: %v", err)
	}
	if _, err := r.String(); !errors.Is(err, ErrType) {
		t.Errorf("String before Next: %v", err)
	}
	if err := r.Enter(); err == nil {
		t.Error("Enter before Next: no error")
	}
	if err := r.Exit(); !errors.Is(err, ErrUnbalanced) {
		t.Errorf("Exit before Enter: %v", err)
	}

	// A double read as a float keeps its 8-byte width.
	r = NewReader(hx("0b 0000000000002940"))
	must(t, r.Next())
	if f, err := r.Float(); err != nil || f != 12.5 || r.IsFloat32() {
		t.Errorf("12.5: got %v %v float32=%v", f, err, r.IsFloat32())
	}

	var zero Reader
	if zero.Kind() != KindInvalid || zero.Tag() != Anonymous() {
		t.Errorf("zero Reader: %v %v", zero.Kind(), zero.Tag())
	}
	if err := zero.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("zero Reader Next: %v", err)
	}

	// Next over the unentered top-level container reaches the end.
	r = NewReader(encoding1)
	must(t, r.Next())
	if err := r.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("after skipping Encoding1: %v", err)
	}
}

// TestTLV.cpp: CheckTLVWriter/TestTLVWriterErrorHandling (line 3335), the cases
// our API can express: closing with a container open, ending with none open.
func TestCHIPWriterErrorHandling(t *testing.T) {
	w := NewWriter()
	w.StartStruct(tp1(1))
	w.StartStruct(tp1(1))
	w.End()
	if _, err := w.Bytes(); !errors.Is(err, ErrUnbalanced) {
		t.Errorf("container left open: %v", err)
	}
	w = NewWriter()
	w.End()
	if _, err := w.Bytes(); !errors.Is(err, ErrUnbalanced) {
		t.Errorf("end with no container: %v", err)
	}
}

// TestTLV.cpp: CheckTLVReader/TestTLVReader_NextOverContainer (line 3843) and
// TestTLVReader_SkipOverContainer (line 3885): passing over any container with Next
// lands where entering, walking and exiting it does.
func TestCHIPSkipOverContainer(t *testing.T) {
	type step struct {
		depth int
		s     string
	}
	var walk func(r *Reader, depth, skip int, n *int, out *[]step) error
	walk = func(r *Reader, depth, skip int, n *int, out *[]step) error {
		for {
			err := r.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			*out = append(*out, step{depth, fmt.Sprintf("%v %v", r.Tag(), r.Kind())})
			switch r.Kind() {
			case KindStruct, KindArray, KindList:
				*n++
				if *n == skip {
					continue
				}
				if err := r.Enter(); err != nil {
					return err
				}
				if err := walk(r, depth+1, skip, n, out); err != nil {
					return err
				}
				if err := r.Exit(); err != nil {
					return err
				}
			}
		}
	}
	trace := func(skip int) ([]step, int) {
		var out []step
		n := 0
		if err := walk(NewReader(encoding1), 0, skip, &n, &out); err != nil {
			t.Fatalf("skip %d: %v", skip, err)
		}
		return out, n
	}
	full, containers := trace(0)
	if containers != 5 {
		t.Fatalf("Encoding1 has %d containers, want 5", containers)
	}
	for k := 1; k <= containers; k++ {
		var want []step
		n, cut := 0, -1
		for _, s := range full {
			if cut >= 0 && s.depth > cut {
				continue
			}
			cut = -1
			want = append(want, s)
			if strings.HasSuffix(s.s, " struct") || strings.HasSuffix(s.s, " array") || strings.HasSuffix(s.s, " list") {
				if n++; n == k {
					cut = s.depth
				}
			}
		}
		got, _ := trace(k)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("skip container %d:\n got %v\nwant %v", k, got, want)
		}
	}
}

// TestTLV.cpp: TLVReaderFuzzTest (line 4421). CHIP mutates Encoding1 for five
// seconds and expects every read to fail; this runs every single-byte mutation
// (the fixed values, then every XOR mask) and requires an error or a different tree.
func TestCHIPReaderFuzz(t *testing.T) {
	fixed := []byte{0x00, 0x01, 0xFF, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x27, 0x30, 0x35, 0x36, 0x18}
	want := encoding1Values()
	buf := bytes.Clone(encoding1)
	try := func(i int, v byte) {
		if v == encoding1[i] {
			return
		}
		buf[i] = v
		if vals, err := Decode(buf); err == nil && equalValues(vals, want) {
			t.Errorf("offset %d: 0x%02X -> 0x%02X reads as Encoding1", i, encoding1[i], v)
		}
		buf[i] = encoding1[i]
	}
	for i := range encoding1 {
		for _, v := range fixed {
			try(i, v)
		}
		for m := 1; m < 256; m++ {
			try(i, encoding1[i]^byte(m))
		}
	}
}

// utf8Element is ReadUtf8TlvBytes (TestTLV.cpp line 5070): an anonymous UTF-8
// string with a 1-byte length.
func utf8Element(payload []byte) []byte {
	return cat([]byte{typeUTF8Len1, byte(len(payload))}, payload)
}

func readString(b []byte) (string, error) {
	r := NewReader(b)
	if err := r.Next(); err != nil {
		return "", err
	}
	return r.String()
}

func writeString(s string) error {
	w := NewWriter()
	w.String(Anonymous(), s)
	_, err := w.Bytes()
	return err
}

// UTF-8 rules of spec A.11.2. CHIP checks them on write by default and on read
// only when CHIP_CONFIG_TLV_VALIDATE_CHAR_STRING_ON_READ is set; we always check
// (the strict expectation of the same tests).
func TestCHIPUTF8(t *testing.T) {
	invalid := []struct{ src, name, payload string }{
		{"CheckValidateCharStringRejectsMalformedUtf8 (line 5109), CheckUtf8ValidationOnReadRejectsInvalidSequences (line 5172)", "overlong A", "c181"},
		{"CheckValidateCharStringRejectsMalformedUtf8 (line 5109), CheckUtf8ValidationOnReadRejectsInvalidSequences (line 5172)", "high surrogate", "eda080"},
		{"CheckValidateCharStringRejectsMalformedUtf8 (line 5109), CheckUtf8ValidationOnReadRejectsInvalidSequences (line 5172)", "truncated 3-byte", "e280"},
		{"CheckValidateCharStringRejectsMalformedUtf8 (line 5109), CheckUtf8ValidationOnReadRejectsInvalidSequences (line 5172)", "lone continuation", "80"},
		{"CheckValidateCharStringRejectsMalformedUtf8 (line 5109), CheckUtf8ValidationOnReadRejectsInvalidSequences (line 5172)", "above U+10FFFF", "f4908080"},
		{"CheckUtf8ValidationOnWriteRejectsInvalidSequences (line 5226), CheckUtf8ValidationOnWriteEnforcedAtSingleEntryPoint (line 5579)", "overlong NUL", "c080"},
		{"CheckUtf8ValidationOnWriteRejectsInvalidSequences (line 5226)", "truncated 2-byte", "c3"},
		{"CheckUtf8ValidationOnWriteRejectsInvalidSequences (line 5226)", "low surrogate", "edb080"},
		{"CheckUtf8ValidationOnReadValidatesBytesAfterInformationSeparator1 (line 5289), CheckLsidOverloadStrictPathRejectsInvalidUtf8AfterIs1 (line 5544)", "bad byte after IS1", "68691f80"},
		{"CheckTLVGetLocalizedStringIdentifierRejectsInvalidUtf8Prefix (line 5335), CheckTLVGetLocalizedStringIdentifierParityThroughPublicApi (line 5396), CheckLsidOverloadStrictPathRejectsInvalidUtf8Prefix (line 5453)", "bad byte before IS1", "c31f37"},
	}
	for _, c := range invalid {
		p := hx(c.payload)
		if _, err := readString(utf8Element(p)); !errors.Is(err, ErrInvalid) {
			t.Errorf("TestTLV.cpp: %s: read %s: got %v, want ErrInvalid", c.src, c.name, err)
		}
		if _, err := Decode(utf8Element(p)); !errors.Is(err, ErrInvalid) {
			t.Errorf("TestTLV.cpp: %s: decode %s: got %v, want ErrInvalid", c.src, c.name, err)
		}
		if err := writeString(string(p)); !errors.Is(err, ErrInvalid) {
			t.Errorf("TestTLV.cpp: %s: write %s: got %v, want ErrInvalid", c.src, c.name, err)
		}
	}
	// CheckUtf8ValidationOnReadValidates2ByteLengthForm (line 5314)
	if _, err := readString(hx("0d 0200 c181")); !errors.Is(err, ErrInvalid) {
		t.Errorf("2-byte length form, overlong A: got %v, want ErrInvalid", err)
	}

	valid := []struct{ src, name, payload string }{
		{"CheckValidateCharStringAcceptsConformantStrings (line 5160), CheckUtf8ValidationOnReadAcceptsValidSequences (line 5206)", "U+1F600", "f09f9880"},
		{"CheckValidateCharStringAcceptsConformantStrings (line 5160), CheckUtf8ValidationOnReadAcceptsValidSequences (line 5206)", "BOM prefix", "efbbbf6869"},
		{"CheckValidateCharStringAcceptsConformantStrings (line 5160), CheckUtf8ValidationOnReadAcceptsValidSequences (line 5206)", "empty", ""},
		{"CheckUtf8ValidationOnWriteAcceptsValidSequences (line 5257)", "U+1F4A9", "f09f92a9"},
		{"CheckUtf8ValidationOnReadAcceptsMaxLength1ByteForm (line 5278)", "255 bytes", strings.Repeat("41", 255)},
		{"CheckUtf8ValidationOnReadValidatesBytesAfterInformationSeparator1 (line 5289)", "IS1 then hex", "68691f314641"},
		{"CheckLsidOverloadStrictPathAcceptsConformantPrefix (line 5519)", "Thé IS1 1FA", "5468c3a91f314641"},
	}
	for _, c := range valid {
		p := hx(c.payload)
		if s, err := readString(utf8Element(p)); err != nil || s != string(p) {
			t.Errorf("TestTLV.cpp: %s: read %s: got %q %v", c.src, c.name, s, err)
		}
		if err := writeString(string(p)); err != nil {
			t.Errorf("TestTLV.cpp: %s: write %s: %v", c.src, c.name, err)
		}
	}

	// NUL bytes. Spec A.11.2 only forbids a terminating NUL from senders; CHIP's
	// default read accepts all of these, and so do we. Interior and leading NULs
	// are refused only by CHIP's strict predicate, which goes beyond the spec.
	nul := []struct{ src, name, payload string }{
		{"CheckValidateCharStringRejectsNulBytes (line 5130), CheckUtf8ValidationOnReadRejectsPlainTrailingNul (line 5304)", "trailing", "61626300"},
		{"CheckValidateCharStringRejectsNulBytes (line 5130)", "interior", "610062"},
		{"CheckValidateCharStringRejectsNulBytes (line 5130)", "leading", "006162"},
		{"CheckValidateCharStringRejectsNulBytes (line 5130)", "BOM then NUL", "efbbbf6800"},
		{"CheckUtf8ValidationOnReadRejectsBomWithEmbeddedNulls (line 5268)", "BOM, embedded NULs", "efbbbf68006900"},
		{"CheckTLVGetLocalizedStringIdentifierRejectsTrailingNulPrefix (line 5364), CheckLsidOverloadStrictPathRejectsTrailingNulPrefix (line 5486)", "NUL before IS1", "61001f37"},
	}
	for _, c := range nul {
		p := hx(c.payload)
		if s, err := readString(utf8Element(p)); err != nil || s != string(p) {
			t.Errorf("TestTLV.cpp: %s: read %s: got %q %v", c.src, c.name, s, err)
		}
	}
	for _, c := range nul[1:3] {
		if err := writeString(string(hx(c.payload))); err != nil {
			t.Errorf("TestTLV.cpp: %s: write %s: %v", c.src, c.name, err)
		}
	}
}

// TestTLV.cpp: CheckValidateCharStringRejectsNulBytes (line 5130); CHIP's writer
// applies the trailing-NUL half of it (TLVWriter.cpp PutString).
func TestCHIPWriterRejectsTrailingNul(t *testing.T) {
	if err := writeString("abc\x00"); !errors.Is(err, ErrInvalid) {
		t.Errorf("got %v, want ErrInvalid (spec A.11.2: no terminating null)", err)
	}
}

package dm

// Ports of connectedhomeip range tests at commit 3e201930b3019c69194a6cc46f3505584dffdde0;
// clusters/CONFORMANCE.md lists every case.

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// intCase is one integer value checked against a data type of the given width.
type intCase struct {
	line     int
	label    string
	bits     int
	signed   bool
	nullable bool
	u        uint64
	s        int64
	ok       bool
}

// check encodes the value with the Writer, then reads it back through GetUint/GetInt and
// encodes it through PutUint/PutInt; both must give the expected verdict.
func (c intCase) check(t *testing.T, src string) {
	t.Helper()
	w := tlv.NewWriter()
	if c.signed {
		w.Int(tlv.Anonymous(), c.s)
	} else {
		w.Uint(tlv.Anonymous(), c.u)
	}
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		t.Fatal(err)
	}
	var getErr, putErr error
	pw := tlv.NewWriter()
	if c.signed {
		var v int64
		v, getErr = GetInt[int64](r, c.bits, c.nullable)
		if getErr == nil && v != c.s {
			t.Errorf("%s: read %d, want %d", src, v, c.s)
		}
		putErr = PutInt(pw, tlv.Anonymous(), c.s, c.bits, c.nullable)
	} else {
		var v uint64
		v, getErr = GetUint[uint64](r, c.bits, c.nullable)
		if getErr == nil && v != c.u {
			t.Errorf("%s: read %d, want %d", src, v, c.u)
		}
		putErr = PutUint(pw, tlv.Anonymous(), c.u, c.bits, c.nullable)
	}
	for _, err := range []error{getErr, putErr} {
		if c.ok && err != nil {
			t.Errorf("%s: %v", src, err)
		}
		if !c.ok && !errors.Is(err, ErrRange) {
			t.Errorf("%s: got %v, want ErrRange", src, err)
		}
	}
}

// src/app/tests/suites/TestCluster.yaml: every writeAttribute of an integer, bitmap or enum
// attribute with a literal value. CONSTRAINT_ERROR there is ErrRange here.
var yamlCases = []intCase{
	{line: 110, label: "Write attribute BITMAP8 Max Value", bits: 8, nullable: false, u: 255, ok: true},
	{line: 122, label: "Write attribute BITMAP8 Min Value", bits: 8, nullable: false, u: 0, ok: true},
	{line: 142, label: "Write attribute BITMAP16 Max Value", bits: 16, nullable: false, u: 65535, ok: true},
	{line: 154, label: "Write attribute BITMAP16 Min Value", bits: 16, nullable: false, u: 0, ok: true},
	{line: 174, label: "Write attribute BITMAP32 Max Value", bits: 32, nullable: false, u: 4294967295, ok: true},
	{line: 186, label: "Write attribute BITMAP32 Min Value", bits: 32, nullable: false, u: 0, ok: true},
	{line: 206, label: "Write attribute BITMAP64 Max Value", bits: 64, nullable: false, u: 18446744073709551615, ok: true},
	{line: 218, label: "Write attribute BITMAP64 Min Value", bits: 64, nullable: false, u: 0, ok: true},
	{line: 238, label: "Write attribute INT8U Max Value", bits: 8, nullable: false, u: 255, ok: true},
	{line: 250, label: "Write attribute INT8U Min Value", bits: 8, nullable: false, u: 0, ok: true},
	{line: 270, label: "Write attribute INT16U Max Value", bits: 16, nullable: false, u: 65535, ok: true},
	{line: 282, label: "Write attribute INT16U Min Value", bits: 16, nullable: false, u: 0, ok: true},
	{line: 302, label: "Write attribute INT32U Max Value", bits: 32, nullable: false, u: 4294967295, ok: true},
	{line: 314, label: "Write attribute INT32U Min Value", bits: 32, nullable: false, u: 0, ok: true},
	{line: 334, label: "Write attribute INT64U Max Value", bits: 64, nullable: false, u: 18446744073709551615, ok: true},
	{line: 346, label: "Write attribute INT64U Min Value", bits: 64, nullable: false, u: 0, ok: true},
	{line: 366, label: "Write attribute INT8S Max Value", bits: 8, signed: true, nullable: false, s: 127, ok: true},
	{line: 378, label: "Write attribute INT8S Min Value", bits: 8, signed: true, nullable: false, s: -128, ok: true},
	{line: 390, label: "Write attribute INT8S Default Value", bits: 8, signed: true, nullable: false, s: 0, ok: true},
	{line: 410, label: "Write attribute INT16S Max Value", bits: 16, signed: true, nullable: false, s: 32767, ok: true},
	{line: 422, label: "Write attribute INT16S Min Value", bits: 16, signed: true, nullable: false, s: -32768, ok: true},
	{line: 434, label: "Write attribute INT16S Default Value", bits: 16, signed: true, nullable: false, s: 0, ok: true},
	{line: 454, label: "Write attribute INT32S Max Value", bits: 32, signed: true, nullable: false, s: 2147483647, ok: true},
	{line: 466, label: "Write attribute INT32S Min Value", bits: 32, signed: true, nullable: false, s: -2147483648, ok: true},
	{line: 478, label: "Write attribute INT32S Default Value", bits: 32, signed: true, nullable: false, s: 0, ok: true},
	{line: 498, label: "Write attribute INT64S Max Value", bits: 64, signed: true, nullable: false, s: 9223372036854775807, ok: true},
	{line: 510, label: "Write attribute INT64S Min Value", bits: 64, signed: true, nullable: false, s: -9223372036854775807, ok: true},
	{line: 522, label: "Write attribute INT64S Default Value", bits: 64, signed: true, nullable: false, s: 0, ok: true},
	{line: 654, label: "Write attribute ENUM8 Max Value", bits: 8, nullable: false, u: 255, ok: true},
	{line: 666, label: "Write attribute ENUM8 Min Value", bits: 8, nullable: false, u: 0, ok: true},
	{line: 686, label: "Write attribute ENUM16 Max Value", bits: 16, nullable: false, u: 65535, ok: true},
	{line: 698, label: "Write attribute ENUM16 Min Value", bits: 16, nullable: false, u: 0, ok: true},
	{line: 937, label: "Write attribute EPOCH_US Max Value", bits: 64, nullable: false, u: 18446744073709551615, ok: true},
	{line: 949, label: "Write attribute EPOCH_US Min Value", bits: 64, nullable: false, u: 0, ok: true},
	{line: 969, label: "Write attribute EPOCH_S Max Value", bits: 32, nullable: false, u: 4294967295, ok: true},
	{line: 981, label: "Write attribute EPOCH_S Min Value", bits: 32, nullable: false, u: 0, ok: true},
	{line: 1029, label: "Write attribute vendor_id", bits: 16, nullable: false, u: 17, ok: true},
	{line: 1041, label: "Restore attribute vendor_id", bits: 16, nullable: false, u: 0, ok: true},
	{line: 1727, label: "Write attribute NULLABLE_BITMAP8 Max Value", bits: 8, nullable: true, u: 254, ok: true},
	{line: 1739, label: "Write attribute NULLABLE_BITMAP8 Invalid Value", bits: 8, nullable: true, u: 255, ok: false},
	{line: 1775, label: "Write attribute NULLABLE_BITMAP16 Max Value", bits: 16, nullable: true, u: 65534, ok: true},
	{line: 1787, label: "Write attribute NULLABLE_BITMAP16 Invalid Value", bits: 16, nullable: true, u: 65535, ok: false},
	{line: 1815, label: "Write attribute NULLABLE_BITMAP32 Max Value", bits: 32, nullable: true, u: 4294967294, ok: true},
	{line: 1827, label: "Write attribute NULLABLE_BITMAP32 Invalid Value", bits: 32, nullable: true, u: 4294967295, ok: false},
	{line: 1855, label: "Write attribute NULLABLE_BITMAP64 Max Value", bits: 64, nullable: true, u: 18446744073709551614, ok: true},
	{line: 1867, label: "Write attribute NULLABLE_BITMAP64 Invalid Value", bits: 64, nullable: true, u: 18446744073709551615, ok: false},
	{line: 1895, label: "Write attribute NULLABLE_INT8U Min Value", bits: 8, nullable: true, u: 0, ok: true},
	{line: 1907, label: "Write attribute NULLABLE_INT8U Max Value", bits: 8, nullable: true, u: 254, ok: true},
	{line: 1919, label: "Write attribute NULLABLE_INT8U Invalid Value", bits: 8, nullable: true, u: 255, ok: false},
	{line: 1967, label: "Write attribute NULLABLE_INT8U Value", bits: 8, nullable: true, u: 128, ok: true},
	{line: 1990, label: "Write attribute NULLABLE_INT16U Min Value", bits: 16, nullable: true, u: 0, ok: true},
	{line: 2002, label: "Write attribute NULLABLE_INT16U Max Value", bits: 16, nullable: true, u: 65534, ok: true},
	{line: 2014, label: "Write attribute NULLABLE_INT16U Invalid Value", bits: 16, nullable: true, u: 65535, ok: false},
	{line: 2055, label: "Write attribute NULLABLE_INT16U Value", bits: 16, nullable: true, u: 32000, ok: true},
	{line: 2078, label: "Write attribute NULLABLE_INT32U Min Value", bits: 32, nullable: true, u: 0, ok: true},
	{line: 2090, label: "Write attribute NULLABLE_INT32U Max Value", bits: 32, nullable: true, u: 4294967294, ok: true},
	{line: 2102, label: "Write attribute NULLABLE_INT32U Invalid Value", bits: 32, nullable: true, u: 4294967295, ok: false},
	{line: 2143, label: "Write attribute NULLABLE_INT32U Value", bits: 32, nullable: true, u: 2147483647, ok: true},
	{line: 2166, label: "Write attribute NULLABLE_INT64U Min Value", bits: 64, nullable: true, u: 0, ok: true},
	{line: 2178, label: "Write attribute NULLABLE_INT64U Max Value", bits: 64, nullable: true, u: 18446744073709551614, ok: true},
	{line: 2190, label: "Write attribute NULLABLE_INT64U Invalid Value", bits: 64, nullable: true, u: 18446744073709551615, ok: false},
	{line: 2231, label: "Write attribute NULLABLE_INT64U Value", bits: 64, nullable: true, u: 18000000000000000000, ok: true},
	{line: 2254, label: "Write attribute NULLABLE_INT8S Min Value", bits: 8, signed: true, nullable: true, s: -127, ok: true},
	{line: 2266, label: "Write attribute NULLABLE_INT8S Invalid Value", bits: 8, signed: true, nullable: true, s: -128, ok: false},
	{line: 2307, label: "Write attribute NULLABLE_INT8S Value", bits: 8, signed: true, nullable: true, s: -127, ok: true},
	{line: 2330, label: "Write attribute NULLABLE_INT16S Min Value", bits: 16, signed: true, nullable: true, s: -32767, ok: true},
	{line: 2342, label: "Write attribute NULLABLE_INT16S Invalid Value", bits: 16, signed: true, nullable: true, s: -32768, ok: false},
	{line: 2383, label: "Write attribute NULLABLE_INT16S Value", bits: 16, signed: true, nullable: true, s: -32767, ok: true},
	{line: 2406, label: "Write attribute NULLABLE_INT32S Min Value", bits: 32, signed: true, nullable: true, s: -2147483647, ok: true},
	{line: 2418, label: "Write attribute NULLABLE_INT32S Invalid Value", bits: 32, signed: true, nullable: true, s: -2147483648, ok: false},
	{line: 2459, label: "Write attribute NULLABLE_INT32S Value", bits: 32, signed: true, nullable: true, s: -2147483647, ok: true},
	{line: 2482, label: "Write attribute NULLABLE_INT64S Min Value", bits: 64, signed: true, nullable: true, s: -9223372036854775807, ok: true},
	{line: 2538, label: "Write attribute NULLABLE_INT64S Value", bits: 64, signed: true, nullable: true, s: -9223372036854775807, ok: true},
	{line: 2685, label: "Write attribute NULLABLE_ENUM8 Min Value", bits: 8, nullable: true, u: 0, ok: true},
	{line: 2697, label: "Write attribute NULLABLE_ENUM8 Max Value", bits: 8, nullable: true, u: 254, ok: true},
	{line: 2709, label: "Write attribute NULLABLE_ENUM8 Invalid Value", bits: 8, nullable: true, u: 255, ok: false},
	{line: 2737, label: "Write attribute NULLABLE_ENUM16 Min Value", bits: 16, nullable: true, u: 0, ok: true},
	{line: 2749, label: "Write attribute NULLABLE_ENUM16 Max Value", bits: 16, nullable: true, u: 65534, ok: true},
	{line: 2761, label: "Write attribute NULLABLE_ENUM16 Invalid Value", bits: 16, nullable: true, u: 65535, ok: false},
	{line: 2494, label: "Write attribute NULLABLE_INT64S Invalid Value", bits: 64, signed: true, nullable: true, s: math.MinInt64, ok: false},
}

func TestCHIPYAMLIntegerRanges(t *testing.T) {
	for _, c := range yamlCases {
		c.check(t, fmt.Sprintf("TestCluster.yaml line %d: %s", c.line, c.label))
	}
}

// src/app/tests/TestNumericAttributeTraits.cpp: the working values of each test, and the
// null marker (all ones unsigned, most negative signed) that fits a plain type but not a
// nullable one. The storage byte order (LE/BE) is attribute storage, not TLV.
func TestCHIPNumericAttributeTraits(t *testing.T) {
	type traits struct {
		test   string
		line   int
		bits   int
		signed bool
		values []int64 // signed working values
		uvalue uint64  // unsigned working value
		null   uint64  // unsigned null marker
		snull  int64   // signed null marker
	}
	cases := []traits{
		{"Test_UINT8", 41, 8, false, nil, 17, 0xFF, 0},
		{"Test_SINT8", 89, 8, true, []int64{17}, 0, 0, -128},
		{"Test_SimpleEnum", 143, 8, false, nil, 1, 0xFF, 0},
		{"Test_UINT24_LE/BE", 203, 24, false, nil, 0x123456, 16777215, 0},
		{"Test_SINT24_LE/BE", 299, 24, true, []int64{8388335, -8379887}, 0, 0, -8388608},
		{"Test_UINT40_LE/BE", 441, 40, false, nil, 0x123456789A, 1099511627775, 0},
		{"Test_SINT40_LE/BE", 536, 40, true, []int64{549754699503, -548611612143}, 0, 0, -549755813888},
		{"Test_UINT48_LE/BE", 678, 48, false, nil, 0x123456789ABC, 281474976710655, 0},
		{"Test_SINT48_LE/BE", 774, 48, true, []int64{139642270580463, -140371271933423}, 0, 0, -140737488355328},
		{"Test_UINT56_LE/BE", 916, 56, false, nil, 0x123456789ABCDE, 72057594037927935, 0},
		{"Test_SINT56_LE/BE", 1012, 56, true, []int64{35766018033778415, -35916280616508911}, 0, 0, -36028797018963968},
	}
	for _, c := range cases {
		src := fmt.Sprintf("TestNumericAttributeTraits.cpp: %s (line %d)", c.test, c.line)
		if c.signed {
			for _, v := range c.values {
				for _, n := range []bool{false, true} {
					intCase{bits: c.bits, signed: true, nullable: n, s: v, ok: true}.check(t, src)
				}
			}
			intCase{bits: c.bits, signed: true, s: c.snull, ok: true}.check(t, src+" null fits plain")
			intCase{bits: c.bits, signed: true, nullable: true, s: c.snull}.check(t, src+" null not in nullable")
			continue
		}
		for _, n := range []bool{false, true} {
			intCase{bits: c.bits, nullable: n, u: c.uvalue, ok: true}.check(t, src)
		}
		intCase{bits: c.bits, u: c.null, ok: true}.check(t, src+" null fits plain")
		intCase{bits: c.bits, nullable: true, u: c.null}.check(t, src+" null not in nullable")
	}
}

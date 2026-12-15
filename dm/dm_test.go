package dm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

func TestOptionalNullable(t *testing.T) {
	var o Optional[Nullable[uint16]]
	if o.Present() {
		t.Error("zero Optional is present")
	}
	o = Some(Null[uint16]())
	if n, ok := o.Get(); !ok || !n.IsNull() {
		t.Error("Some(Null) lost")
	}
	o = Some(NonNull[uint16](7))
	if n, _ := o.Get(); n.IsNull() {
		t.Error("Some(NonNull) is null")
	} else if v, _ := n.Get(); v != 7 {
		t.Errorf("value %d", v)
	}
	var n Nullable[string]
	if !n.IsNull() {
		t.Error("zero Nullable is not null")
	}
	if Some(3).Or(5) != 3 || (Optional[int]{}).Or(5) != 5 {
		t.Error("Or")
	}
}

// Spec 7.19.1.3 and 7.19.1.4: the tables of usable ranges per width.
func TestSpecIntegerRangeTables(t *testing.T) {
	unsigned := []struct {
		bits           int
		maxNullable    uint64
		maxNotNullable uint64
	}{
		{8, 254, 255},
		{16, 65534, 65535},
		{24, 16777214, 16777215},
		{32, 4294967294, 4294967295},
		{40, 1099511627774, 1099511627775},
		{48, 281474976710654, 281474976710655},
		{56, 72057594037927934, 72057594037927935},
		{64, 18446744073709551614, 18446744073709551615},
	}
	for _, c := range unsigned {
		if MaxUint(c.bits, true) != c.maxNullable || MaxUint(c.bits, false) != c.maxNotNullable {
			t.Errorf("uint%d: max %d/%d", c.bits, MaxUint(c.bits, true), MaxUint(c.bits, false))
		}
		src := "spec 7.19.1.3 table"
		intCase{bits: c.bits, u: c.maxNotNullable, ok: true}.check(t, src)
		intCase{bits: c.bits, nullable: true, u: c.maxNullable, ok: true}.check(t, src)
		intCase{bits: c.bits, nullable: true, u: c.maxNotNullable}.check(t, src)
		if c.bits < 64 {
			intCase{bits: c.bits, u: c.maxNotNullable + 1}.check(t, src)
		}
	}
	signed := []struct {
		bits                    int
		minNullable, minNotNull int64
		max                     int64
	}{
		{8, -127, -128, 127},
		{16, -32767, -32768, 32767},
		{24, -8388607, -8388608, 8388607},
		{32, -2147483647, -2147483648, 2147483647},
		{40, -549755813887, -549755813888, 549755813887},
		{48, -140737488355327, -140737488355328, 140737488355327},
		{56, -36028797018963967, -36028797018963968, 36028797018963967},
		{64, -9223372036854775807, -9223372036854775808, 9223372036854775807},
	}
	for _, c := range signed {
		if MinInt(c.bits, true) != c.minNullable || MinInt(c.bits, false) != c.minNotNull || MaxInt(c.bits) != c.max {
			t.Errorf("int%d: %d/%d/%d", c.bits, MinInt(c.bits, true), MinInt(c.bits, false), MaxInt(c.bits))
		}
		src := "spec 7.19.1.4 table"
		intCase{bits: c.bits, signed: true, s: c.minNotNull, ok: true}.check(t, src)
		intCase{bits: c.bits, signed: true, s: c.max, ok: true}.check(t, src)
		intCase{bits: c.bits, signed: true, nullable: true, s: c.minNullable, ok: true}.check(t, src)
		intCase{bits: c.bits, signed: true, nullable: true, s: c.max, ok: true}.check(t, src)
		intCase{bits: c.bits, signed: true, nullable: true, s: c.minNotNull}.check(t, src)
		if c.bits < 64 {
			intCase{bits: c.bits, signed: true, s: c.max + 1}.check(t, src)
			intCase{bits: c.bits, signed: true, s: c.minNotNull - 1}.check(t, src)
		}
	}
}

// Spec 10.3.1: the TLV width follows the value, not the schema type ("a 32-bit value ...
// will be encoded to a 1-byte TLV signed integer"); 10.3.3, 10.3.4: enums and bitmaps the same.
func TestSpecIntegerWidthFollowsValue(t *testing.T) {
	w := tlv.NewWriter()
	if err := PutInt(w, tlv.Anonymous(), int32(-5), 32, false); err != nil {
		t.Fatal(err)
	}
	if err := PutUint(w, tlv.Anonymous(), Map32(1), 32, false); err != nil {
		t.Fatal(err)
	}
	if err := PutUint(w, tlv.Anonymous(), Enum16(2), 16, false); err != nil {
		t.Fatal(err)
	}
	b, _ := w.Bytes()
	if want := []byte{0x00, 0xFB, 0x04, 0x01, 0x04, 0x02}; !bytes.Equal(b, want) {
		t.Errorf("% x, want % x", b, want)
	}
	// A wider-than-needed encoding is still the same value on read.
	r := tlv.NewReader([]byte{0x07, 5, 0, 0, 0, 0, 0, 0, 0})
	_ = r.Next()
	if v, err := GetUint[uint8](r, 8, false); err != nil || v != 5 {
		t.Errorf("8-byte 5 as uint8: %d %v", v, err)
	}
}

// Spec 10.3: the TLV type of each schema type. Signed into unsigned and back is a type error.
func TestSpecTLVTypes(t *testing.T) {
	read := func(b []byte) *tlv.Reader {
		r := tlv.NewReader(b)
		if err := r.Next(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := GetUint[uint8](read([]byte{0x00, 0x01}), 8, false); !errors.Is(err, tlv.ErrType) {
		t.Errorf("signed TLV as uint: %v", err)
	}
	if _, err := GetInt[int8](read([]byte{0x04, 0x01}), 8, false); !errors.Is(err, tlv.ErrType) {
		t.Errorf("unsigned TLV as int: %v", err)
	}
	if _, err := GetUint[uint8](read([]byte{0x14}), 8, true); !errors.Is(err, tlv.ErrType) {
		t.Errorf("null as uint: %v", err)
	}
	f64 := []byte{0x0B, 0, 0, 0, 0, 0, 0, 0xF0, 0x3F}
	if _, err := GetFloat32(read(f64)); !errors.Is(err, tlv.ErrType) {
		t.Errorf("8-byte float as single: %v", err) // spec 10.3.2
	}
	if v, err := GetFloat64(read([]byte{0x0A, 0, 0, 0x80, 0x3F})); err != nil || v != 1 {
		t.Errorf("4-byte float as double: %v %v", v, err)
	}
	if _, err := GetBytes(read([]byte{0x0C, 0x01, 'a'})); !errors.Is(err, tlv.ErrType) {
		t.Errorf("UTF-8 string as octstr: %v", err) // spec 10.3.5, 10.3.6
	}
	if _, err := GetString(read([]byte{0x0C, 0x02, 'a', 0})); !errors.Is(err, tlv.ErrInvalid) {
		t.Errorf("terminating NUL: %v", err) // spec A.11.2
	}
	if v, err := GetString(read([]byte{0x0C, 0x03, 'a', 0, 'b'})); err != nil || v != "a\x00b" {
		t.Errorf("interior NUL: %q %v", v, err)
	}
	in := []byte{0x10, 0x02, 1, 2}
	b, err := GetBytes(read(in))
	if err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Fatalf("octstr: %v %v", b, err)
	}
	in[2] = 9
	if b[0] != 1 {
		t.Error("GetBytes aliases the input")
	}
}

// Spec 7.19.1, 7.19.2: base and derived type tables (size column), as spelled in the data model XML.
func TestSpecTypesTable(t *testing.T) {
	want := map[string]struct {
		kind Kind
		bits int
	}{
		"bool": {KindBool, 0}, "map8": {KindUint, 8}, "map16": {KindUint, 16}, "map32": {KindUint, 32}, "map64": {KindUint, 64},
		"uint8": {KindUint, 8}, "uint16": {KindUint, 16}, "uint24": {KindUint, 24}, "uint32": {KindUint, 32},
		"uint40": {KindUint, 40}, "uint48": {KindUint, 48}, "uint56": {KindUint, 56}, "uint64": {KindUint, 64},
		"int8": {KindInt, 8}, "int16": {KindInt, 16}, "int24": {KindInt, 24}, "int32": {KindInt, 32},
		"int40": {KindInt, 40}, "int48": {KindInt, 48}, "int56": {KindInt, 56}, "int64": {KindInt, 64},
		"single": {KindFloat32, 0}, "double": {KindFloat64, 0}, "octstr": {KindBytes, 0}, "string": {KindString, 0},
		"percent": {KindUint, 8}, "percent100ths": {KindUint, 16}, "epoch-us": {KindUint, 64}, "epoch-s": {KindUint, 32},
		"utc": {KindUint, 32}, "posix-ms": {KindUint, 64}, "systime-us": {KindUint, 64}, "systime-ms": {KindUint, 64},
		"elapsed-s": {KindUint, 32}, "temperature": {KindInt, 16}, "power-mW": {KindInt, 64}, "amperage-mA": {KindInt, 64},
		"voltage-mV": {KindInt, 64}, "energy-mWh": {KindInt, 64}, "power-mVA": {KindInt, 64}, "energy-mVAh": {KindInt, 64},
		"power-mVAR": {KindInt, 64}, "energy-mVARh": {KindInt, 64}, "money": {KindInt, 64},
		"enum8": {KindUint, 8}, "enum16": {KindUint, 16}, "priority": {KindUint, 8}, "status": {KindUint, 8},
		"group-id": {KindUint, 16}, "endpoint-no": {KindUint, 16}, "vendor-id": {KindUint, 16}, "devtype-id": {KindUint, 32},
		"fabric-id": {KindUint, 64}, "fabric-idx": {KindUint, 8}, "cluster-id": {KindUint, 32}, "attrib-id": {KindUint, 32},
		"attribute-id": {KindUint, 32}, "field-id": {KindUint, 32}, "event-id": {KindUint, 32}, "command-id": {KindUint, 32},
		"action-id": {KindUint, 8}, "trans-id": {KindUint, 32}, "node-id": {KindUint, 64}, "subject-id": {KindUint, 64},
		"entry-idx": {KindUint, 16}, "data-ver": {KindUint, 32}, "event-no": {KindUint, 64},
		"namespace": {KindUint, 8}, "tag": {KindUint, 8},
		"ipadr": {KindBytes, 0}, "ipv4adr": {KindBytes, 0}, "ipv6adr": {KindBytes, 0}, "ipv6pre": {KindBytes, 0}, "hwadr": {KindBytes, 0},
		"SemanticTagStruct": {KindStruct, 0},
	}
	for name, st := range SpecTypes {
		w, ok := want[name]
		if !ok {
			t.Errorf("%s: not in the spec table", name)
			continue
		}
		if st.Kind != w.kind || st.Bits != w.bits {
			t.Errorf("%s: kind %d bits %d, want %d %d", name, st.Kind, st.Bits, w.kind, w.bits)
		}
	}
	for name := range want {
		if _, ok := SpecTypes[name]; !ok {
			t.Errorf("%s: missing", name)
		}
	}
	// Every integer type takes its largest plain value and refuses its null marker when nullable.
	for name, st := range SpecTypes {
		switch st.Kind {
		case KindUint:
			intCase{bits: st.Bits, u: MaxUint(st.Bits, false), ok: true}.check(t, name)
			intCase{bits: st.Bits, nullable: true, u: MaxUint(st.Bits, false)}.check(t, name)
		case KindInt:
			intCase{bits: st.Bits, signed: true, s: MinInt(st.Bits, false), ok: true}.check(t, name)
			intCase{bits: st.Bits, signed: true, nullable: true, s: MinInt(st.Bits, false)}.check(t, name)
		}
	}
}

// Spec 7.19.2.1, 7.19.2.2, 7.19.2.9: ranges of derived types; constraints, not decode errors.
func TestSpecDerivedRanges(t *testing.T) {
	if !Percent(100).Valid() || Percent(101).Valid() {
		t.Error("percent")
	}
	if !Percent100ths(10000).Valid() || Percent100ths(10001).Valid() {
		t.Error("percent100ths")
	}
	if !Temperature(-27315).Valid() || Temperature(-27316).Valid() || !Temperature(32767).Valid() {
		t.Error("temperature")
	}
}

func TestSemanticTagRoundTrip(t *testing.T) {
	cases := []SemanticTag{
		{MfgCode: Null[VendorID](), NamespaceID: 7, Tag: 2},
		{MfgCode: NonNull[VendorID](0xFFF1), NamespaceID: 0x80, Tag: 1, Label: Some(NonNull("Bathroom"))},
		{MfgCode: Null[VendorID](), NamespaceID: 1, Tag: 3, Label: Some(Null[string]())},
	}
	for _, c := range cases {
		w := tlv.NewWriter()
		if err := c.EncodeTLV(w, tlv.Anonymous()); err != nil {
			t.Fatal(err)
		}
		b, _ := w.Bytes()
		r := tlv.NewReader(b)
		_ = r.Next()
		var got SemanticTag
		if err := got.DecodeTLV(r); err != nil {
			t.Fatal(err)
		}
		if got != c {
			t.Errorf("%+v, want %+v", got, c)
		}
	}
	// MfgCode 0xFFFF is the null marker of a nullable vendor-id.
	bad := SemanticTag{MfgCode: NonNull[VendorID](0xFFFF)}
	if err := bad.EncodeTLV(tlv.NewWriter(), tlv.Anonymous()); !errors.Is(err, ErrRange) {
		t.Errorf("MfgCode 0xFFFF: %v", err)
	}
	// Tag missing.
	r := tlv.NewReader([]byte{0x15, 0x34, 0x00, 0x24, 0x01, 0x07, 0x18})
	_ = r.Next()
	var s SemanticTag
	if err := s.DecodeTLV(r); !errors.Is(err, ErrMissing) {
		t.Errorf("missing Tag: %v", err)
	}
}

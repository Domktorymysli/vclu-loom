package mdns

// Ports of connectedhomeip src/lib/dnssd/wire/tests and wire/records/tests at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0 (vendored in
// third_party/connectedhomeip/dnssd-tests). Each test names the file and line.

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

// cstr is a C string literal without its terminating NUL, as the CHIP tests use them.
func cstr(s string) []byte { return []byte(s) }

func mustName(t *testing.T, b []byte, off int) Name {
	t.Helper()
	n, _, err := readName(b, off)
	if err != nil {
		t.Fatalf("readName(%q, %d): %v", b, off, err)
	}
	return n
}

// TestQName.cpp:43 IteratorTest
func TestCHIPQNameIterator(t *testing.T) {
	if n := mustName(t, cstr("\x04test\x00"), 0); !reflect.DeepEqual(n, Name{"test"}) {
		t.Errorf("one item: %v", n)
	}
	if n := mustName(t, cstr("\x04this\x02is\x01a\x04test\x00"), 0); !reflect.DeepEqual(n, Name{"this", "is", "a", "test"}) {
		t.Errorf("many items: %v", n)
	}
	ptr := cstr("abc\x02is\x01a\x04test\x00\x04this\xc0\x03\x00") // sizeof includes the NUL
	if n := mustName(t, ptr, 14); !reflect.DeepEqual(n, Name{"this", "is", "a", "test"}) {
		t.Errorf("pointer: %v", n)
	}
}

// TestQName.cpp:95 ErrorTest and :125 InvalidReferencing
func TestCHIPQNameErrors(t *testing.T) {
	cases := []struct {
		data []byte
		off  int
	}{
		{cstr("\x04test"), 0},         // :98 truncated
		{cstr("\x02"), 0},             // :105
		{cstr("\xc0"), 0},             // :112
		{cstr("\x00\xc0"), 1},         // :128 pointer cut by the range
		{cstr("\x04test\xc0\x00"), 0}, // :137 infinite recursion
		{cstr("\x04test\xc0\x05"), 0}, // :146 own element
		{cstr("\xc0\x00"), 0},         // :155 own element at start
		{cstr("\x04test\xc0\x07"), 0}, // :163 forward reference
	}
	for _, c := range cases {
		if n, _, err := readName(c.data, c.off); err == nil {
			t.Errorf("readName(%q, %d) = %v, want error", c.data, c.off, n)
		}
	}
}

// TestQName.cpp:177 Comparison, :212, :235 case-insensitive, :274 SerializedCompare
func TestCHIPQNameCompare(t *testing.T) {
	many := mustName(t, cstr("\x04this\x02is\x01a\x04test\x00"), 0)
	for _, c := range []struct {
		n    Name
		want bool
	}{
		{Name{"this"}, false},
		{Name{"this", "is"}, false},
		{Name{"is", "a", "test"}, false},
		{Name{"this", "is", "a", "test"}, true},
		{Name{"this", "is", "a", "test", "suffix"}, false},
		{Name{"prefix", "this", "is", "a", "test"}, false},
	} {
		if many.Equal(c.n) != c.want {
			t.Errorf("Equal(%v) != %v", c.n, c.want)
		}
	}
	mixed := mustName(t, cstr("\x04thIs\x02iS\x01a\x04tEst\x00"), 0)
	for _, n := range []Name{{"this", "is", "a", "test"}, {"THIS", "IS", "A", "test"}, {"THIS", "IS", "A", "TEST"}} {
		if !mixed.Equal(n) {
			t.Errorf("case-insensitive %v", n)
		}
	}
	full := []struct {
		a, b Name
		want bool
	}{
		{Name{"this", "is", "a", "test"}, Name{"this", "IS", "a", "TEST"}, true},
		{Name{"THIS", "IS", "a", "tesT"}, Name{"this", "IS", "A", "TEst"}, true},
		{Name{"THIS", "IS", "a", "test"}, Name{"this", "IS", "A", "NEST"}, false},
		{Name{"THIS", "IS", "a"}, Name{"this", "IS", "A", "NEST"}, false},
		{Name{"THIS", "IS", "a"}, Name{"this", "IS"}, false},
		{Name{}, Name{"this"}, false},
	}
	for _, c := range full {
		if c.a.Equal(c.b) != c.want || c.b.Equal(c.a) != c.want {
			t.Errorf("%v vs %v", c.a, c.b)
		}
	}
	t1 := mustName(t, cstr("\x04this\x02is\x01a\x04test\x00"), 0)
	t2 := mustName(t, cstr("\x04ThIs\x02is\x01A\x04tESt\x00"), 0)
	diff := mustName(t, cstr("\x04this\x02is\x09different\x00"), 0)
	ptr := mustName(t, cstr("\x03abc\x02is\x01a\x04test\x00\x04this\xc0\x04\x00"), 15)
	if !t1.Equal(t2) || t1.Equal(diff) || !ptr.Equal(t1) || !ptr.Equal(t2) || ptr.Equal(Name{"this", "is"}) {
		t.Error("serialized compare")
	}
	if _, _, err := readName(cstr("\x04this\x02is"), 0); err == nil {
		t.Error("kThisIs is unterminated")
	}
}

// header12 builds a message header.
func header12(id, flags, qd, an, ns, ar uint16) []byte {
	return []byte{byte(id >> 8), byte(id), byte(flags >> 8), byte(flags), 0, byte(qd), 0, byte(an), 0, byte(ns), 0, byte(ar)}
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestParser.cpp:85 ParsesQuestion
func TestCHIPParserQuestion(t *testing.T) {
	pkt := cat(header12(0x1234, 0, 1, 0, 0, 0), cstr("\x04host\x05local\x00"), []byte{0, 0x0C, 0, 1})
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	want := []Question{{Name: Name{"host", "local"}, Type: TypePTR, Class: ClassIN}}
	if m.ID != 0x1234 || len(m.Answers) != 0 || !reflect.DeepEqual(m.Questions, want) {
		t.Errorf("got %+v", m)
	}
}

// TestParser.cpp:116 QuestionUnicastFlagIsSplitFromClass
func TestCHIPParserUnicastFlag(t *testing.T) {
	pkt := cat(header12(0x1234, 0, 1, 0, 0, 0), cstr("\x04host\x00"), []byte{0, 1, 0x80, 1})
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if q := m.Questions[0]; !q.Unicast || q.Class != ClassIN {
		t.Errorf("got %+v", q)
	}
}

// TestParser.cpp:141 ReportsEachSectionSeparately
func TestCHIPParserSections(t *testing.T) {
	pkt := cat(header12(0x1234, 0x8400, 0, 1, 1, 1),
		cstr("\x01a\x00"), []byte{0, 0x10, 0x80, 1, 0, 0, 0, 10, 0, 1, 0xAA},
		cstr("\x01b\x00"), []byte{0, 0x02, 0, 1, 0, 0, 0, 20, 0, 1, 0xBB},
		cstr("\x01c\x00"), []byte{0, 0x01, 0, 1, 0, 0, 0, 30, 0, 1, 0xCC})
	// CHIP keeps record data opaque; we decode TXT and A, and the one-byte TXT
	// (string length 170) and A data are malformed, so the packet is refused.
	// The sections are checked with both types changed to an opaque one (99).
	if _, err := Parse(pkt); err == nil {
		t.Error("malformed TXT and A data must be refused")
	}
	pkt[16], pkt[44] = 99, 99
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Response || !m.Authoritative || len(m.Answers) != 1 || len(m.Authorities) != 1 || len(m.Additionals) != 1 {
		t.Fatalf("got %+v", m)
	}
	// Unlike the question unicast bit, the cache-flush bit is reported apart from the class.
	a := m.Answers[0]
	if !a.Name.Equal(Name{"a"}) || a.TTL != 10 || !a.CacheFlush || a.Class != ClassIN ||
		!reflect.DeepEqual(a.Data, Unknown{T: 99, Data: []byte{0xAA}}) {
		t.Errorf("answer %+v", a)
	}
	ns := m.Authorities[0]
	if !ns.Name.Equal(Name{"b"}) || ns.TTL != 20 || ns.CacheFlush || !reflect.DeepEqual(ns.Data, Unknown{T: 2, Data: []byte{0xBB}}) {
		t.Errorf("authority %+v", ns)
	}
	ad := m.Additionals[0]
	if !ad.Name.Equal(Name{"c"}) || ad.TTL != 30 || !reflect.DeepEqual(ad.Data, Unknown{T: 99, Data: []byte{0xCC}}) {
		t.Errorf("additional %+v", ad)
	}
}

// TestParser.cpp:199 ResolvesCompressedRecordName
func TestCHIPParserCompressedName(t *testing.T) {
	pkt := cat(header12(0x1234, 0, 1, 1, 0, 0), cstr("\x04host\x05local\x00"), []byte{0, 1, 0, 1},
		[]byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0x3C, 0, 4, 10, 0, 0, 1})
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	r := m.Answers[0]
	if !r.Name.Equal(Name{"host", "local"}) || r.Data != (A{Addr: netip.MustParseAddr("10.0.0.1")}) {
		t.Errorf("got %+v", r)
	}
}

// TestParser.cpp:259 UnknownRecordTypeKeepsDataOpaque
func TestCHIPParserUnknownType(t *testing.T) {
	pkt := cat(header12(0x1234, 0, 0, 0, 0, 1), cstr("\x04host\x05local\x00"),
		[]byte{0, 0x19, 0, 1, 0, 0, 0x0E, 0x10, 0, 6, 1, 2, 3, 4, 5, 6})
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	r := m.Additionals[0]
	if r.Type() != 25 || r.Class != ClassIN || r.TTL != 3600 || !reflect.DeepEqual(r.Data, Unknown{T: 25, Data: []byte{1, 2, 3, 4, 5, 6}}) {
		t.Errorf("got %+v", r)
	}
}

// TestParser.cpp:294, :312, :347, :355
func TestCHIPParserHeaderAndLimits(t *testing.T) {
	m, err := Parse(header12(0x1234, 0, 0, 0, 0, 0))
	if err != nil || m.ID != 0x1234 {
		t.Errorf("header only: %v %v", m, err)
	}
	if _, err := Parse(header12(0x1234, 0x2800, 0, 0, 0, 0)); !errors.Is(err, ErrOpcode) {
		t.Errorf("opcode 5: %v", err)
	}
	if _, err := Parse([]byte{0x12, 0x34, 0, 0, 0, 0}); err == nil {
		t.Error("truncated header accepted")
	}
	pkt := cat(header12(0x1234, 0, 0, 1, 0, 0), cstr("\x04host\x00"), []byte{0, 0x19, 0, 1, 0, 0, 0x0E, 0x10, 0, 0x20, 1, 2})
	if _, err := Parse(pkt); err == nil {
		t.Error("record data past the end accepted")
	}
}

// TestRecordData.cpp:32 SrvRecordSimpleParsing and :69 SrvWithPtrRecord
func TestCHIPRecordDataSRV(t *testing.T) {
	rec := cat([]byte{0, 12, 0, 3, 0x12, 0x34}, cstr("\x04some\x04test\x05local\x00"))
	d, err := readRData(rec, TypeSRV, 0, len(rec))
	want := SRV{Priority: 12, Weight: 3, Port: 0x1234, Target: Name{"some", "test", "local"}}
	if err != nil || !reflect.DeepEqual(d, want) {
		t.Errorf("simple: %v %v", d, err)
	}
	rec = cat(cstr("xyz\x04some\x04test\x00"), []byte{0, 12, 0, 3, 0x12, 0x34}, cstr("\x03foo\xc0\x03"))
	d, err = readRData(rec, TypeSRV, 14, len(rec))
	want = SRV{Priority: 12, Weight: 3, Port: 0x1234, Target: Name{"foo", "some", "test"}}
	if err != nil || !reflect.DeepEqual(d, want) {
		t.Errorf("with pointer: %v %v", d, err)
	}
}

// TestRecordData.cpp:109 ARecordParsing, :131 AAAARecordParsing
func TestCHIPRecordDataAddresses(t *testing.T) {
	if d, err := readRData([]byte{10, 11, 12, 13}, TypeA, 0, 4); err != nil || d != (A{Addr: netip.MustParseAddr("10.11.12.13")}) {
		t.Errorf("A: %v %v", d, err)
	}
	b := []byte{0x12, 0x23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34, 0x56, 0x78, 0x9a}
	if d, err := readRData(b, TypeAAAA, 0, 16); err != nil || d != (AAAA{Addr: netip.MustParseAddr("1223::3456:789A")}) {
		t.Errorf("AAAA: %v %v", d, err)
	}
}

// TestRecordData.cpp:148 PtrRecordSimpleParsing, :172 PtrRecordComplexParsing, :281 PtrRecordRejectsTruncatedName
func TestCHIPRecordDataPTR(t *testing.T) {
	rec := cstr("\x04some\x04test\x05local\x00")
	if d, err := readRData(rec, TypePTR, 0, len(rec)); err != nil || !reflect.DeepEqual(d, PTR{Target: Name{"some", "test", "local"}}) {
		t.Errorf("simple: %v %v", d, err)
	}
	rec = cstr("xyz\x04some\x04test\x00\x03bar\x03baz\xc0\x03\x03foo\xc0\x0e")
	if d, err := readRData(rec, TypePTR, 24, len(rec)); err != nil || !reflect.DeepEqual(d, PTR{Target: Name{"foo", "bar", "baz", "some", "test"}}) {
		t.Errorf("complex: %v %v", d, err)
	}
	rec = cstr("\x04som")
	if d, err := readRData(rec, TypePTR, 0, len(rec)); err == nil {
		t.Errorf("truncated: %v", d)
	}
}

// TestRecordData.cpp:226 TxtRecord and :245 TxtRecordZeroLengthEntry
func TestCHIPRecordDataTXT(t *testing.T) {
	rec := cstr("\x04some\x07foo=bar\x05x=y=z\x02a=")
	d, err := readRData(rec, TypeTXT, 0, len(rec))
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"some", ""}, {"foo", "bar"}, {"x", "y=z"}, {"a", ""}}
	if got := TXTPairs(d.(TXT).Strings); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	rec = cstr("\x00\x03foo\x00")
	d, err = readRData(rec, TypeTXT, 0, len(rec))
	if err != nil {
		t.Fatal(err)
	}
	want = [][2]string{{"", ""}, {"foo", ""}, {"", ""}}
	if got := TXTPairs(d.(TXT).Strings); !reflect.DeepEqual(got, want) {
		t.Errorf("zero-length entries: got %q", got)
	}
}

// TestRecordData.cpp:263 SrvRecordRejectsTrailingBytes
func TestCHIPRecordDataSRVTrailing(t *testing.T) {
	rec := cat([]byte{0, 12, 0, 3, 0x12, 0x34}, cstr("\x04some\x00\xff"))
	if d, err := readRData(rec, TypeSRV, 0, len(rec)); err == nil {
		t.Errorf("accepted %v", d)
	}
}

func packRecord(t *testing.T, p *packer, r Record) {
	t.Helper()
	if err := p.record(r); err != nil {
		t.Fatal(err)
	}
}

var fooBar = Name{"foo", "bar"}

// TestResourceRecord.cpp:44 CanWriteSimpleRecord and :79 CanWriteMultipleRecords
func TestCHIPResourceRecordWrite(t *testing.T) {
	fake := func(s string, ttl uint32) Record {
		return Record{Name: fooBar, Class: ClassIN, TTL: ttl, Data: Unknown{T: TypeANY, Data: []byte(s)}}
	}
	p := newPacker(nil)
	packRecord(t, p, fake("somedata", 0x11223344))
	first := cat(cstr("\x03foo\x03bar\x00"), []byte{0, 255, 0, 1, 0x11, 0x22, 0x33, 0x44, 0, 8}, cstr("somedata"))
	if !bytes.Equal(p.buf, first) {
		t.Fatalf("simple:\n got %x\nwant %x", p.buf, first)
	}
	packRecord(t, p, fake("moredata", 0))
	packRecord(t, p, fake("xyz", 0xFF))
	want := cat(first,
		[]byte{0xC0, 0, 0, 255, 0, 1, 0, 0, 0, 0, 0, 8}, cstr("moredata"),
		[]byte{0xC0, 0, 0, 255, 0, 1, 0, 0, 0, 0xFF, 0, 3}, cstr("xyz"))
	if !bytes.Equal(p.buf, want) {
		t.Errorf("multiple:\n got %x\nwant %x", p.buf, want)
	}
	// The section counts of :79 are checked through Message.Pack in TestCHIPResourceRecordCount.
}

// TestResourceRecord.cpp:162 ErrorsOutOnSmallBuffers
func TestCHIPResourceRecordSmallBuffers(t *testing.T) {
	r := Record{Name: fooBar, Class: ClassIN, TTL: 120, Data: Unknown{T: TypeANY, Data: []byte("somedata")}}
	want := cat(cstr("\x03foo\x03bar\x00"), []byte{0, 255, 0, 1, 0, 0, 0, 120, 0, 8}, cstr("somedata"))
	m := &Message{Response: true, Answers: []Record{r}}
	for i := range len(want) {
		if b, _, err := m.pack(headerLen + i); err == nil {
			t.Fatalf("limit %d: packed %x", i, b)
		}
	}
	b, _, err := m.pack(headerLen + len(want))
	if err != nil || !bytes.Equal(b[headerLen:], want) || b[7] != 1 {
		t.Errorf("exact fit: %x %v", b, err)
	}
	// An additional record that does not fit is left out and not counted.
	m = &Message{Response: true, Additionals: []Record{r}}
	if b, n, err := m.pack(headerLen + len(want) - 1); err != nil || n != 0 || len(b) != headerLen || b[11] != 0 {
		t.Errorf("additional over the limit: %x %d %v", b, n, err)
	}
}

// TestResourceRecord.cpp:210 RecordCount (and the counts of :79)
func TestCHIPResourceRecordCount(t *testing.T) {
	r := Record{Name: fooBar, Class: ClassIN, TTL: 120, Data: Unknown{T: TypeANY, Data: []byte("somedata")}}
	m := &Message{Response: true}
	for range 10 {
		m.Answers = append(m.Answers, r)
		m.Authorities = append(m.Authorities, r)
		m.Additionals = append(m.Additionals, r)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b[4:12], []byte{0, 0, 0, 10, 0, 10, 0, 10}) {
		t.Errorf("counts %x", b[4:12])
	}
	got, err := Parse(b)
	if err != nil || len(got.Answers) != 10 || len(got.Authorities) != 10 || len(got.Additionals) != 10 {
		t.Errorf("reparse: %v", err)
	}
}

// TestResourceRecord.cpp:254 CacheFlushBit, :272 SetClass, :296 DeleteFormWritesEmptyRecordData
func TestCHIPResourceRecordClass(t *testing.T) {
	r := Record{Name: fooBar, Class: ClassIN, Data: Unknown{T: TypeANY, Data: []byte("somedata")}}
	classOf := func(r Record) []byte {
		p := newPacker(nil)
		packRecord(t, p, r)
		return p.buf[11:13]
	}
	if !bytes.Equal(classOf(r), []byte{0, 1}) {
		t.Error("no cache flush by default")
	}
	r.CacheFlush = true
	if !bytes.Equal(classOf(r), []byte{0x80, 1}) {
		t.Error("cache flush bit")
	}
	r.CacheFlush = false
	r.Class = 254 // NONE
	if !bytes.Equal(classOf(r), []byte{0, 254}) {
		t.Error("class NONE")
	}
	del := Record{Name: fooBar, Class: ClassANY, TTL: 0, Data: Unknown{T: TypeANY}}
	p := newPacker(nil)
	packRecord(t, p, del)
	want := cat(cstr("\x03foo\x03bar\x00"), []byte{0, 255, 0, 255, 0, 0, 0, 0, 0, 0})
	if !bytes.Equal(p.buf, want) {
		t.Errorf("delete form %x", p.buf)
	}
}

var someTestLocal = Name{"some", "test", "local"}

// TestResourceRecordIP.cpp:34 WriteIPv4 and :137 WriteIPv6
func TestCHIPResourceRecordIP(t *testing.T) {
	for _, ttl := range []uint32{123, 234, 0x1234} {
		p := newPacker(nil)
		packRecord(t, p, Record{Name: someTestLocal, Class: ClassIN, TTL: ttl, Data: A{Addr: netip.MustParseAddr("10.20.30.40")}})
		want := cat(cstr("\x04some\x04test\x05local\x00"), []byte{0, 1, 0, 1, 0, 0, byte(ttl >> 8), byte(ttl), 0, 4, 10, 20, 30, 40})
		if !bytes.Equal(p.buf, want) {
			t.Errorf("IPv4 ttl %d: %x", ttl, p.buf)
		}
	}
	p := newPacker(nil)
	packRecord(t, p, Record{Name: someTestLocal, Class: ClassIN, TTL: 0x12345678, Data: AAAA{Addr: netip.MustParseAddr("fe80::224:32ff:fe19:359b")}})
	want := cat(cstr("\x04some\x04test\x05local\x00"), []byte{0, 28, 0, 1, 0x12, 0x34, 0x56, 0x78, 0, 16,
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x24, 0x32, 0xff, 0xfe, 0x19, 0x35, 0x9b})
	if !bytes.Equal(p.buf, want) {
		t.Errorf("IPv6: %x", p.buf)
	}
}

// TestResourceRecordPtr.cpp:29, TestResourceRecordSrv.cpp:29, TestResourceRecordTxt.cpp:29
func TestCHIPResourceRecordPtrSrvTxt(t *testing.T) {
	p := newPacker(nil)
	packRecord(t, p, Record{Name: someTestLocal, Class: ClassIN, TTL: 123, Data: PTR{Target: Name{"ptr", "addr"}}})
	want := cat(cstr("\x04some\x04test\x05local\x00"), []byte{0, 12, 0, 1, 0, 0, 0, 123, 0, 10}, cstr("\x03ptr\x04addr\x00"))
	if !bytes.Equal(p.buf, want) {
		t.Errorf("PTR: %x", p.buf)
	}
	p = newPacker(nil)
	packRecord(t, p, Record{Name: someTestLocal, Class: ClassIN, TTL: 128, Data: SRV{Port: 0x1234, Target: Name{"my", "server", "name"}}})
	want = cat(cstr("\x04some\x04test\x05local\x00"), []byte{0, 33, 0, 1, 0, 0, 0, 128, 0, 22, 0, 0, 0, 0, 0x12, 0x34},
		cstr("\x02my\x06server\x04name\x00"))
	if !bytes.Equal(p.buf, want) {
		t.Errorf("SRV: %x", p.buf)
	}
	p = newPacker(nil)
	packRecord(t, p, Record{Name: someTestLocal, Class: ClassIN, TTL: 128, Data: TXT{Strings: []string{"a=b", "foo=bar", "flag"}}})
	want = cat(cstr("\x04some\x04test\x05local\x00"), []byte{0, 16, 0, 1, 0, 0, 0, 128, 0, 17}, cstr("\x03a=b\x07foo=bar\x04flag"))
	if !bytes.Equal(p.buf, want) {
		t.Errorf("TXT: %x", p.buf)
	}
}

func packNames(t *testing.T, p *packer, names ...Name) {
	t.Helper()
	for _, n := range names {
		if err := p.name(n); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRecordWriter.cpp:29 BasicWriteTest, :59 SimpleDedup, :87 ComplexDedup, :132 TonsOfReferences
func TestCHIPRecordWriter(t *testing.T) {
	p := newPacker(nil)
	packNames(t, p, Name{"some", "name"}, Name{"abc", "xyz", "here"})
	if want := cstr("\x04some\x04name\x00\x03abc\x03xyz\x04here\x00"); !bytes.Equal(p.buf, want) {
		t.Errorf("basic: %x", p.buf)
	}
	p = newPacker(nil)
	packNames(t, p, Name{"some", "name"}, Name{"other", "name"})
	if want := cstr("\x04some\x04name\x00\x05other\xc0\x05"); !bytes.Equal(p.buf, want) {
		t.Errorf("simple dedup: %x", p.buf)
	}
	p = newPacker(nil)
	packNames(t, p, Name{"some", "name"}, Name{"other", "name"}, Name{"prefix", "of", "other", "name"})
	p.buf = append(p.buf, "xyz"...)
	packNames(t, p, Name{"some", "name", "suffix"}, Name{"more", "suffix"})
	want := cstr("\x04some\x04name\x00\x05other\xc0\x05\x06prefix\x02of\xc0\x0bxyz\x04some\x04name\x06suffix\x00\x04more\xc0\x2c")
	if !bytes.Equal(p.buf, want) {
		t.Errorf("complex dedup:\n got %x\nwant %x", p.buf, want)
	}
	p = newPacker(nil)
	for range 101 {
		packNames(t, p, Name{"some", "name"})
	}
	for range 101 {
		packNames(t, p, Name{"different", "name"})
	}
	if len(p.buf) != 423 {
		t.Errorf("tons of references: %d bytes", len(p.buf))
	}
}

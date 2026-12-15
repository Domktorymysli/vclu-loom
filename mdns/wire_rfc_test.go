package mdns

// RFC examples for the codec: RFC 1035 4.1.4 (compression), RFC 4034 4.3 (NSEC
// wire format), RFC 6763 6.1 (empty TXT), RFC 6762 18.14 (compression in SRV data).

import (
	"bytes"
	"reflect"
	"testing"
)

// RFC 1035 4.1.4: F.ISI.ARPA at 20, FOO.F.ISI.ARPA at 40, ARPA at 64, the root at 92.
func TestRFC1035Compression(t *testing.T) {
	msg := make([]byte, 93)
	copy(msg[20:], "\x01F\x03ISI\x04ARPA\x00")
	copy(msg[40:], "\x03FOO\xc0\x14")
	copy(msg[64:], "\xc0\x1a")
	cases := map[int]Name{20: {"F", "ISI", "ARPA"}, 40: {"FOO", "F", "ISI", "ARPA"}, 64: {"ARPA"}, 92: {}}
	for off, want := range cases {
		n, _, err := readName(msg, off)
		if err != nil || !n.Equal(want) {
			t.Errorf("offset %d: %v %v", off, n, err)
		}
	}
	// Our writer produces the same layout for the same names.
	p := newPacker(nil)
	p.buf = make([]byte, 20)
	p.base = 0
	packNames(t, p, Name{"F", "ISI", "ARPA"})
	p.buf = append(p.buf, make([]byte, 40-len(p.buf))...)
	packNames(t, p, Name{"FOO", "F", "ISI", "ARPA"})
	p.buf = append(p.buf, make([]byte, 64-len(p.buf))...)
	packNames(t, p, Name{"ARPA"})
	if !bytes.Equal(p.buf[20:], msg[20:66]) {
		t.Errorf("writer:\n got %x\nwant %x", p.buf[20:], msg[20:66])
	}
}

// RFC 4034 4.3: alfa.example.com NSEC host.example.com (A MX RRSIG NSEC TYPE1234).
func TestRFC4034NSEC(t *testing.T) {
	rdata := cat(cstr("\x04host\x07example\x03com\x00"),
		[]byte{0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b},
		make([]byte, 26), []byte{0x20})
	d, err := readRData(rdata, TypeNSEC, 0, len(rdata))
	want := NSEC{Next: Name{"host", "example", "com"}, Types: []uint16{1, 15, 46, 47, 1234}}
	if err != nil || !reflect.DeepEqual(d, want) {
		t.Fatalf("read: %v %v", d, err)
	}
	p := newPacker(nil)
	if err := want.pack(p); err != nil || !bytes.Equal(p.buf, rdata) {
		t.Errorf("write:\n got %x\nwant %x", p.buf, rdata)
	}
}

// RFC 6763 6.1: an empty TXT record holds a single zero byte.
func TestRFC6763EmptyTXT(t *testing.T) {
	p := newPacker(nil)
	if err := (TXT{}).pack(p); err != nil || !bytes.Equal(p.buf, []byte{0}) {
		t.Errorf("got %x %v", p.buf, err)
	}
}

// RFC 6762 18.14: SRV targets are compressed in Multicast DNS.
func TestRFC6762CompressedSRV(t *testing.T) {
	host := Name{"B75AFB458ECD", "local"}
	m := &Message{Response: true, Answers: []Record{
		{Name: host, Class: ClassIN, TTL: 120, Data: A{Addr: mustAddr("192.0.2.1")}},
		{Name: Name{"x", "_matter", "_tcp", "local"}, Class: ClassIN, TTL: 120, Data: SRV{Port: 5540, Target: host}},
	}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte{0, 0, 0, 0, 0x15, 0xa4, 0xc0, 12}) {
		t.Errorf("SRV target not a pointer to the host name: %x", b)
	}
	got, err := Parse(b)
	if err != nil || !got.Answers[1].Data.(SRV).Target.Equal(host) {
		t.Errorf("reparse: %v %v", got, err)
	}
}

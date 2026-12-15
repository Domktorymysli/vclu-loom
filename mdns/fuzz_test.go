package mdns

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// normalize maps an empty TXT to the single empty string it is written as.
func normalize(m *Message) {
	for _, sec := range [][]Record{m.Answers, m.Authorities, m.Additionals} {
		for i, r := range sec {
			if t, ok := r.Data.(TXT); ok && len(t.Strings) == 0 {
				sec[i].Data = TXT{Strings: []string{""}}
			}
		}
	}
}

// FuzzParse: any input parses or fails without panicking, and a parsed
// message packs and parses back to the same message.
func FuzzParse(f *testing.F) {
	f.Add(cat(header12(0x1234, 0, 1, 0, 0, 0), cstr("\x04host\x05local\x00"), []byte{0, 0x0C, 0, 1}))
	f.Add(cat(header12(0, 0x8400, 0, 1, 0, 0), cstr("\x04host\x05local\x00"), []byte{0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 1}))
	f.Add(cstr("\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\xc0\x0c\x00\x01\x00\x01"))
	m := &Message{Response: true, Answers: []Record{
		{Name: Name{"_matterc", "_udp", "local"}, Class: ClassIN, TTL: 4500, Data: PTR{Target: Name{"DD200C20D25AE5F7", "_matterc", "_udp", "local"}}},
		{Name: Name{"DD200C20D25AE5F7", "_matterc", "_udp", "local"}, Class: ClassIN, CacheFlush: true, TTL: 120, Data: SRV{Port: 11111, Target: Name{"B75AFB458ECD", "local"}}},
		{Name: Name{"DD200C20D25AE5F7", "_matterc", "_udp", "local"}, Class: ClassIN, CacheFlush: true, TTL: 4500, Data: TXT{Strings: []string{"D=840", "CM=2"}}},
		{Name: Name{"B75AFB458ECD", "local"}, Class: ClassIN, CacheFlush: true, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::f515:576f:9783:3f30")}},
		{Name: Name{"B75AFB458ECD", "local"}, Class: ClassIN, CacheFlush: true, TTL: 120, Data: NSEC{Next: Name{"B75AFB458ECD", "local"}, Types: []uint16{TypeAAAA}}},
	}}
	if b, err := m.Pack(); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		out, err := m.Pack()
		if err != nil {
			t.Fatalf("parsed message does not pack: %v\n%+v", err, m)
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("packed message does not parse: %v", err)
		}
		normalize(m)
		normalize(again)
		if !reflect.DeepEqual(m, again) {
			t.Fatalf("round trip:\n%+v\n%+v", m, again)
		}
	})
}

// FuzzResponder: any packet, multicast or from a legacy port, leaves an
// announced responder without panicking and still answering.
func FuzzResponder(f *testing.F) {
	q, _ := anyQuery(ServicesName).Pack()
	f.Add(q, uint16(Port))
	f.Add(q, uint16(40000))
	resp, _ := (&Message{Response: true, Answers: []Record{{Name: ParseName("H.local"), Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::2")}}}}).Pack()
	f.Add(resp, uint16(Port))
	f.Fuzz(func(t *testing.T, b []byte, port uint16) {
		g := newRig(t, "H", ll1)
		g.add(Service{Instance: "x", Type: OperationalType, Port: 1, Subtypes: []string{"_I1"}, TXT: []string{"SII=1"}})
		g.settle()
		g.r.receive(Packet{Data: b, From: netip.AddrPortFrom(g.qAddr, port), Iface: 1})
		g.run(time.Second)
		if len(g.ask(anyQuery(ParseName("_matter._tcp.local")))) == 0 && g.r.HostName() == "H" {
			t.Fatal("responder stopped answering")
		}
	})
}

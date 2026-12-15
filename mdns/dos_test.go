package mdns

// Bounds on what packets from the link can make us hold or do (review of m1/mdns).

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func packed(t *testing.T, m *Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A truncated query's follow-up packets cannot grow its known-answer list past
// maxKnownAnswers, and records we do not publish are not kept at all.
func TestTruncatedKnownAnswersBounded(t *testing.T) {
	g := newRig(t, "H", ll1)
	var subs []string
	for i := range 200 {
		subs = append(subs, fmt.Sprintf("_S%d", i))
	}
	reg := g.add(Service{Instance: "x", Type: OperationalType, Port: 1, Subtypes: subs})
	g.settle()
	from := netip.AddrPortFrom(g.qAddr, Port)
	tc := &Message{Truncated: true, Questions: []Question{{Name: ParseName(opType), Type: TypePTR, Class: ClassIN}}}
	g.r.receive(Packet{Data: packed(t, tc), From: from, Iface: 1})
	foreign := packed(t, &Message{Answers: []Record{{Name: ParseName("evil.local"), Class: ClassIN, TTL: 4500, Data: PTR{Target: ParseName("x.evil.local")}}}})
	for range 3000 {
		g.r.receive(Packet{Data: foreign, From: from, Iface: 1})
	}
	pq := g.r.pending[from]
	if pq == nil || len(pq.known) != 0 {
		t.Fatalf("foreign known answers kept: %v", pq)
	}
	ours := g.r.serviceRecords(reg)
	for i := 0; i < len(ours); i += 20 {
		m := &Message{Answers: ours[i:min(i+20, len(ours))]}
		g.r.receive(Packet{Data: packed(t, m), From: from, Iface: 1})
	}
	if n := len(g.r.pending[from].known); n != maxKnownAnswers {
		t.Errorf("%d known answers kept from %d of ours", n, len(ours))
	}
}

// Truncated queries from many (spoofed) sources wait in a bounded table; the
// rest are answered at once.
func TestPendingQueriesBounded(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	tc := packed(t, &Message{Truncated: true, Questions: []Question{{Name: ParseName(opType), Type: TypePTR, Class: ClassIN}}})
	for i := range 1000 {
		src := netip.AddrPortFrom(netip.AddrFrom16([16]byte{0xfe, 0x80, 14: byte(i >> 8), 15: byte(i)}), Port)
		g.r.receive(Packet{Data: tc, From: src, Iface: 1})
	}
	if n := len(g.r.pending); n != maxPending {
		t.Errorf("%d pending queries", n)
	}
	g.run(600 * 1e6)
	if n := len(g.r.pending); n != 0 {
		t.Errorf("%d pending after their timers", n)
	}
}

func ptrTo(service Name, label string) Record {
	return Record{Name: service, Class: ClassIN, TTL: 4500, Data: PTR{Target: Name{label}.Append(service...)}}
}

// The browser caches only names it browses or resolves, at most maxPerName
// records at a name, and keeps what it has when a flood arrives.
func TestBrowserCacheBounded(t *testing.T) {
	b, _ := newLoneBrowser(t)
	svc := ParseName("_matterc._udp.local")
	other := ParseName("_other._udp.local")
	for i := range 1000 {
		feed(b, ptrTo(other, fmt.Sprint(i)))
	}
	if len(b.entries) != 0 {
		t.Fatalf("%d records cached without a browse", len(b.entries))
	}
	defer b.Browse(svc)()
	feed(b, ptrTo(svc, "real"))
	for i := range 400 {
		feed(b, ptrTo(svc, fmt.Sprint("fake", i)), ptrTo(other, fmt.Sprint(i)))
	}
	if n := len(b.byName[svc.key()]); n != maxPerName || len(b.entries) != maxPerName {
		t.Errorf("%d at the name, %d in all", n, len(b.entries))
	}
	if b.entries["3/"+recordKey(ptrTo(svc, "real"))] == nil {
		t.Error("the real instance was pushed out")
	}
}

// Storing into a full cache costs a bounded number of allocations, not one
// packed record per cached entry.
func TestBrowserStoreCost(t *testing.T) {
	b, _ := newLoneBrowser(t)
	for s := range maxCache / maxPerName {
		svc := Name{fmt.Sprint("_s", s), "_udp", "local"}
		defer b.Browse(svc)()
		for i := range maxPerName {
			feed(b, ptrTo(svc, fmt.Sprint(i)))
		}
	}
	if len(b.entries) != maxCache {
		t.Fatalf("%d entries", len(b.entries))
	}
	data := packed(t, &Message{Response: true, Answers: []Record{ptrTo(Name{"_s0", "_udp", "local"}, "new")}})
	p := Packet{Data: data, From: netip.AddrPortFrom(mustAddr("fe80::77"), Port), Iface: 3}
	if allocs := testing.AllocsPerRun(50, func() { b.receive(p) }); allocs > 100 {
		t.Errorf("%.0f allocations per packet into a full cache", allocs)
	}
}

// Follow-up questions fit one packet whatever the browse found.
func TestBrowserQuestionsBounded(t *testing.T) {
	g := newBrowserRig(t)
	svc := ParseName("_matterc._udp.local")
	defer g.b.Browse(svc)()
	g.run(time.Second)
	g.queriesSent()
	for i := range maxPerName {
		feed(g.b, ptrTo(svc, fmt.Sprintf("%016X", i)))
	}
	g.run(100 * time.Millisecond)
	qs := g.queriesSent()
	if len(qs) == 0 {
		t.Fatal("no follow-up query")
	}
	for _, m := range qs {
		if b := packed(t, m); len(m.Questions) > maxQuestions || len(b) > maxPacket {
			t.Errorf("%d questions, %d bytes", len(m.Questions), len(b))
		}
	}
}

// RFC 6762 11: packets from sources that are neither link-local nor inside an
// on-link prefix are ignored, so off-link hosts cannot use us as a reflector.
func TestRFC6762SourceAddressCheck(t *testing.T) {
	g := newRig(t, "H")
	g.host.SetInterfaces(MemInterface{Interface{Index: 1, Addrs: []netip.Addr{ll1, mustAddr("2001:db8:1::10")},
		Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}}, "lan"})
	_ = g.r.InterfacesChanged()
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	q := packed(t, &Message{Questions: []Question{{Name: ParseName("x." + opType), Type: TypeSRV, Class: ClassIN}}})
	sent := func(from string) int {
		g.run(1100 * time.Millisecond)
		g.net.TakeLog()
		g.r.receive(Packet{Data: q, From: netip.AddrPortFrom(mustAddr(from), 40000), Iface: 1})
		return len(g.net.TakeLog())
	}
	if n := sent("2001:db8:2::66"); n != 0 {
		t.Errorf("answered an off-link source: %d packets", n)
	}
	if n := sent("2001:db8:1::66"); n != 1 {
		t.Errorf("on-link prefix source: %d packets", n)
	}
	if n := sent("fe80::66"); n != 1 {
		t.Errorf("link-local source: %d packets", n)
	}
	b, _ := newLoneBrowser(t)
	inst := ParseName("x._matter._tcp.local")
	defer b.Lookup(inst)()
	data := packed(t, &Message{Response: true, Answers: []Record{{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 1, Target: ParseName("h.local")}}}})
	b.receive(Packet{Data: data, From: netip.AddrPortFrom(mustAddr("2001:db8:2::66"), Port), Iface: 3})
	if len(b.entries) != 0 {
		t.Error("browser cached a response from off link")
	}
}

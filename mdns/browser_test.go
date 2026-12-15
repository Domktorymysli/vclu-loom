package mdns

// Browser: ports of connectedhomeip src/lib/dnssd/tests/TestIncrementalResolve.cpp and
// (partly) TestActiveResolveAttempts.cpp at commit 3e201930b3019c69194a6cc46f3505584dffdde0,
// RFC 6762 caching and querying, and browsing our own responder.

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
)

type browserRig struct {
	*rig
	b       *Browser
	changes int
}

// newBrowserRig puts a browser on the querier's link (its own host, interface 3 "en3").
func newBrowserRig(t *testing.T, addrs ...netip.Addr) *browserRig {
	g := &browserRig{rig: newRig(t, "B75AFB458ECD", addrs...)}
	bh := g.net.NewHost(MemInterface{Interface{Index: 3, Name: "en3", Addrs: []netip.Addr{mustAddr("fe80::3")}}, "lan"})
	var err error
	g.b, err = NewBrowser(BrowserConfig{Network: bh, Clock: g.clk, Rand: seeded(2), OnChange: func() { g.changes++ }})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// feed delivers a response straight to the browser, as received on interface 3.
func feed(b *Browser, recs ...Record) {
	data, _ := (&Message{Response: true, Answers: recs}).Pack()
	b.receive(Packet{Data: data, From: netip.AddrPortFrom(mustAddr("fe80::77"), Port), Iface: 3})
}

func newLoneBrowser(t *testing.T) (*Browser, *clock.Fake) {
	clk := clock.NewFake(epoch)
	h := NewMemNetwork().NewHost(MemInterface{Interface{Index: 3, Name: "en3"}, "lan"})
	b, err := NewBrowser(BrowserConfig{Network: h, Clock: clk, Rand: seeded(3)})
	if err != nil {
		t.Fatal(err)
	}
	return b, clk
}

// TestIncrementalResolve.cpp:270 TestParseOperational
func TestCHIPIncrementalResolveOperational(t *testing.T) {
	b, _ := newLoneBrowser(t)
	inst := Name{"1234567898765432-ABCDEFEDCBAABCDE", "_matter", "_tcp", "local"}
	host := Name{"abcd", "local"}
	defer b.Lookup(inst)() // CHIP's resolver starts from the instance name too
	feed(b, Record{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 0x1234, Target: host}})
	if s, ok := b.Resolve(inst); !ok || len(s.Addrs) != 0 || !s.Host.Equal(host) {
		t.Fatalf("after SRV: %+v", s) // no address yet
	}
	feed(b,
		Record{Name: Name{"different", "local"}, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::aabb:ccdd:2233:4455")}},
		Record{Name: host, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::abcd:ef11:2233:4455")}},
		// TXT entries belong to the instance, not the host.
		Record{Name: host, Class: ClassIN, TTL: 120, Data: TXT{Strings: []string{"some", "foo=bar", "x=y=z", "a=", "T=1"}}},
		Record{Name: inst, Class: ClassIN, TTL: 120, Data: TXT{Strings: []string{"foo=bar", "SII=23"}}})
	s, ok := b.Resolve(inst)
	if !ok {
		t.Fatal("not resolved")
	}
	fid, node, txt, err := s.Operational()
	if err != nil || fid != 0x1234567898765432 || node != 0xABCDEFEDCBAABCDE {
		t.Errorf("peer %x %x %v", fid, node, err)
	}
	if s.Port != 0x1234 || len(s.Addrs) != 1 || s.Addrs[0] != mustAddr("fe80::abcd:ef11:2233:4455%en3") {
		t.Errorf("resolved %+v", s)
	}
	if txt.TCPClient || txt.TCPServer || txt.SessionActiveInterval.Present() || txt.SessionIdleInterval != ms32(23) {
		t.Errorf("txt %+v", txt)
	}
}

// TestIncrementalResolve.cpp:349 TestParseCommissionable
func TestCHIPIncrementalResolveCommissionable(t *testing.T) {
	b, _ := newLoneBrowser(t)
	inst := Name{"C5038835313B8B98", "_matterc", "_udp", "local"}
	host := Name{"abcd", "local"}
	defer b.Lookup(inst)()
	feed(b,
		Record{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 0x1234, Target: host}},
		Record{Name: Name{"different", "local"}, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::aabb:ccdd:2233:4455")}},
		Record{Name: host, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::abcd:ef11:2233:4455")}},
		Record{Name: host, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::f0f1:f2f3:f4f5:1234")}},
		Record{Name: host, Class: ClassIN, TTL: 120, Data: TXT{Strings: []string{"some", "foo=bar", "x=y=z", "a=", "SII=123"}}},
		Record{Name: inst, Class: ClassIN, TTL: 120, Data: TXT{Strings: []string{"foo=bar", "SAI=321", "D=22345", "VP=321+654", "DN=mytest"}}})
	s, ok := b.Resolve(inst)
	if !ok || s.Port != 0x1234 {
		t.Fatalf("resolved %+v", s)
	}
	want := []netip.Addr{mustAddr("fe80::abcd:ef11:2233:4455%en3"), mustAddr("fe80::f0f1:f2f3:f4f5:1234%en3")}
	if !slices.Equal(s.Addrs, want) {
		t.Errorf("addrs %v", s.Addrs)
	}
	// CHIP keeps D=22345; spec 4.3.1.5 limits D to four digits and 12 bits, so it is ignored here.
	c := s.Commissionable()
	if c.TCPClient || c.TCPServer || c.SessionActiveInterval != ms32(321) || c.SessionIdleInterval.Present() ||
		c.LongDiscriminator != 0 || c.VendorID != dm.Some[uint16](321) || c.ProductID != dm.Some[uint16](654) || c.DeviceName != "mytest" {
		t.Errorf("txt %+v", c)
	}
}

// queriesSent counts the browser's queries on the link since the last call.
func (g *browserRig) queriesSent() []*Message {
	var out []*Message
	for _, p := range g.net.TakeLog() {
		if p.From.Addr() != mustAddr("fe80::3") {
			continue
		}
		m, _ := Parse(p.Data)
		out = append(out, m)
	}
	return out
}

// TestActiveResolveAttempts.cpp:50 and :93 (timing part): after the first query the
// next comes 1 s later, then 2 s; stopping ends the queries. CHIP sends the first at
// once; RFC 6762 5.2 delays it 20-120 ms. The first asks for a unicast reply.
func TestCHIPActiveResolveTiming(t *testing.T) {
	g := newBrowserRig(t)
	stop := g.b.Browse(ParseName("_L1234._sub._matterc._udp.local"))
	g.run(firstQueryMax)
	first := g.queriesSent()
	if len(first) != 1 || !first[0].Questions[0].Unicast {
		t.Fatalf("first query %+v", first)
	}
	g.run(900 * time.Millisecond)
	if n := len(g.queriesSent()); n != 0 {
		t.Errorf("%d queries before 1 s", n)
	}
	g.run(200 * time.Millisecond)
	second := g.queriesSent()
	if len(second) != 1 || second[0].Questions[0].Unicast {
		t.Fatalf("second query %+v", second)
	}
	g.run(1800 * time.Millisecond)
	if n := len(g.queriesSent()); n != 0 {
		t.Errorf("%d queries before 2 s", n)
	}
	g.run(300 * time.Millisecond)
	if n := len(g.queriesSent()); n != 1 {
		t.Errorf("third query: %d", n)
	}
	stop()
	g.run(time.Minute)
	if n := len(g.queriesSent()); n != 0 {
		t.Errorf("%d queries after stop", n)
	}
}

// Browsing our own responder: commissionable by subtype and operational by SRV
// lookup (spec 4.3.1.14 browse examples, 4.3.2.8 recommendation 3).
func TestBrowseOwnResponder(t *testing.T) {
	g := newBrowserRig(t, ll1)
	s, err := CommissionableService(CommissionableParams{Instance: "DD200C20D25AE5F7", Port: 11111,
		TXT: CommissionableTXT{LongDiscriminator: 840, CommissioningMode: 2}}, g.rnd)
	if err != nil {
		t.Fatal(err)
	}
	reg := g.add(s)
	g.add(OperationalService(0x87E1B004E235A130, 0x8FC7772401CD0696, 22222, CommonTXT{SessionIdleInterval: ms32(500)}))
	g.settle()
	g.b.entries, g.b.byName = map[string]*cached{}, map[string]map[string]*cached{} // forget the announcements: browsing must find them by querying
	stop := g.b.Browse(ParseName("_L840._sub._matterc._udp.local"))
	g.run(500 * time.Millisecond)
	inst := g.b.Instances(ParseName("_L840._sub._matterc._udp.local"))
	if len(inst) != 1 || inst[0].Label() != "DD200C20D25AE5F7" || inst[0].Port != 11111 ||
		!slices.Equal(inst[0].Addrs, []netip.Addr{mustAddr("fe80::f515:576f:9783:3f30%en3")}) || inst[0].Commissionable().LongDiscriminator != 840 {
		t.Fatalf("instances %+v", inst)
	}
	if g.changes == 0 {
		t.Error("OnChange not called")
	}
	// The next query carries the known answers, so the responder stays silent (RFC 6762 7.1).
	g.got = nil
	g.run(1500 * time.Millisecond)
	if n := len(g.responses()); n != 0 {
		t.Errorf("%d responses despite known answers", n)
	}
	stop()
	// Lookup of an operational instance.
	opName := ParseName("87E1B004E235A130-8FC7772401CD0696._matter._tcp.local")
	stopL := g.b.Lookup(opName)
	g.run(500 * time.Millisecond)
	stopL()
	si, ok := g.b.Resolve(opName)
	if !ok || si.Port != 22222 || len(si.Addrs) != 1 {
		t.Fatalf("lookup %+v", si)
	}
	if _, _, txt, err := si.Operational(); err != nil || txt.SessionIdleInterval != ms32(500) {
		t.Errorf("operational txt %+v %v", txt, err)
	}
	// A goodbye removes the instance a second later (RFC 6762 10.1).
	reg.Remove()
	g.run(500 * time.Millisecond)
	if len(g.b.Instances(ParseName("_L840._sub._matterc._udp.local"))) != 1 {
		t.Error("goodbye applied before one second")
	}
	g.run(time.Second)
	if n := len(g.b.Instances(ParseName("_L840._sub._matterc._udp.local"))); n != 0 {
		t.Errorf("%d instances after goodbye", n)
	}
}

// RFC 6762 10.2: a cache-flush record replaces the set received over a second before;
// records expire with their TTL; responses from another port are ignored.
func TestRFC6762BrowserCache(t *testing.T) {
	b, clk := newLoneBrowser(t)
	host := Name{"h", "local"}
	inst := Name{"i", "_matter", "_tcp", "local"}
	defer b.Lookup(inst)()
	feed(b, Record{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 1, Target: host}},
		Record{Name: host, Class: ClassIN, TTL: 120, Data: AAAA{Addr: mustAddr("2001:db8::1")}})
	clk.Advance(2 * time.Second)
	feed(b, Record{Name: host, Class: ClassIN, CacheFlush: true, TTL: 120, Data: AAAA{Addr: mustAddr("2001:db8::2")}})
	if s, _ := b.Resolve(inst); len(s.Addrs) != 2 {
		t.Errorf("flushed at once: %v", s.Addrs)
	}
	clk.Advance(1100 * time.Millisecond)
	if s, _ := b.Resolve(inst); !slices.Equal(s.Addrs, []netip.Addr{mustAddr("2001:db8::2")}) {
		t.Errorf("after flush: %v", s.Addrs)
	}
	clk.Advance(120 * time.Second)
	if _, ok := b.Resolve(inst); ok {
		t.Error("SRV outlived its TTL")
	}
	data, _ := (&Message{Response: true, Answers: []Record{{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 1, Target: host}}}}).Pack()
	b.receive(Packet{Data: data, From: netip.AddrPortFrom(mustAddr("fe80::77"), 1234), Iface: 3})
	if _, ok := b.Resolve(inst); ok {
		t.Error("response from port 1234 cached")
	}
}

// FuzzBrowser: any packet leaves the browser working.
func FuzzBrowser(f *testing.F) {
	data, _ := (&Message{Response: true, Answers: []Record{
		{Name: ParseName("_matterc._udp.local"), Class: ClassIN, TTL: 120, Data: PTR{Target: ParseName("i._matterc._udp.local")}},
		{Name: ParseName("i._matterc._udp.local"), Class: ClassIN, CacheFlush: true, TTL: 120, Data: SRV{Port: 1, Target: ParseName("h.local")}},
	}}).Pack()
	f.Add(data)
	f.Fuzz(func(t *testing.T, b []byte) {
		br, clk := newLoneBrowser(t)
		stop := br.Browse(ParseName("_matterc._udp.local"))
		br.receive(Packet{Data: b, From: netip.AddrPortFrom(mustAddr("fe80::77"), Port), Iface: 3})
		clk.Advance(2 * time.Second)
		_ = br.Instances(ParseName("_matterc._udp.local"))
		stop()
		_ = br.Close()
	})
}

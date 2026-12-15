package mdns

// Responder behaviour against RFC 6762 and RFC 6763, and the record sets of the
// spec 4.3.1.14 and 4.3.2.9 examples.

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// sent parses the packets the responder sent (not the querier) since the last call.
func (g *rig) sent() []*Message {
	var out []*Message
	for _, p := range g.net.TakeLog() {
		if p.Link != "lan" || p.From.Addr() == g.qAddr {
			continue
		}
		m, err := Parse(p.Data)
		if err != nil {
			g.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func probes(ms []*Message) (n int) {
	for _, m := range ms {
		if !m.Response && len(m.Authorities) > 0 {
			n++
		}
	}
	return n
}

func announcements(ms []*Message) (n int) {
	for _, m := range ms {
		if m.Response {
			n++
		}
	}
	return n
}

var ll1 = mustAddr("fe80::f515:576f:9783:3f30")

// RFC 6762 8.1 and 8.3: three probes 250 ms apart (the first within 250 ms),
// with QU questions of type ANY and the proposed records in the authority
// section, no answers while probing, then two announcements a second apart.
func TestRFC6762ProbeAndAnnounce(t *testing.T) {
	g := newRig(t, "B75AFB458ECD", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 22222})
	g.net.TakeLog()
	g.run(250 * time.Millisecond)
	first := g.sent()
	if probes(first) != 1 || announcements(first) != 0 {
		t.Fatalf("first 250 ms: %d probes, %d responses", probes(first), announcements(first))
	}
	p := first[0]
	for _, q := range p.Questions {
		if q.Type != TypeANY || !q.Unicast {
			t.Errorf("probe question %+v", q)
		}
	}
	names := []string{}
	for _, q := range p.Questions {
		names = append(names, q.Name.String())
	}
	if !slices.Contains(names, "B75AFB458ECD.local") || !slices.Contains(names, "x._matter._tcp.local") {
		t.Errorf("probe names %v", names)
	}
	for _, a := range p.Authorities {
		if a.CacheFlush {
			t.Errorf("cache-flush bit in a probe: %v", a)
		}
	}
	// While probing nothing is answered.
	if got := g.askFor(anyQuery(ParseName("x._matter._tcp.local")), 150*time.Millisecond); len(got) != 0 {
		t.Errorf("answered while probing: %v", recordsOf(got))
	}
	g.run(850 * time.Millisecond)
	// The remaining two probes and the first announcement.
	ms := g.sent()
	if probes(ms) != 2 || announcements(ms) != 1 {
		t.Errorf("then %d probes, %d announcements", probes(ms), announcements(ms))
	}
	g.run(time.Second)
	if n := announcements(g.sent()); n != 1 {
		t.Errorf("second announcement: %d", n)
	}
	g.run(5 * time.Second)
	if ms := g.sent(); len(ms) != 0 {
		t.Errorf("%d more packets after announcing", len(ms))
	}
}

// RFC 6762 8.3 and RFC 6763: the announcement carries every record, unique ones with
// cache-flush; spec 4.3.1.14 lists the commissionable records of its example.
func TestSpecCommissionableRecords(t *testing.T) {
	g := newRig(t, "B75AFB458ECD", ll1)
	g.add(Service{
		Instance: "DD200C20D25AE5F7", Type: CommissionableType, Port: 11111,
		Subtypes: []string{"_S3", "_L840", "_CM"}, TXT: []string{"D=840", "CM=2"},
	})
	g.run(3 * time.Second)
	var ann *Message
	for _, m := range g.sent() {
		if m.Response {
			ann = m
			break
		}
	}
	if ann == nil {
		t.Fatal("no announcement")
	}
	inst := "DD200C20D25AE5F7._matterc._udp.local"
	want := []expect{
		ptr("_matterc._udp.local", inst), ptr("_S3._sub._matterc._udp.local", inst),
		ptr("_L840._sub._matterc._udp.local", inst), ptr("_CM._sub._matterc._udp.local", inst),
		srv(inst, "B75AFB458ECD.local", 11111), txt(inst, "D=840", "CM=2"),
		{typ: TypeAAAA, name: "B75AFB458ECD.local"},
		// Ours beyond the example: the enumeration (RFC 6763 9, with subtypes as CHIP).
		ptr(sdName, cType), ptr(sdName, "_S3._sub."+cType), ptr(sdName, "_L840._sub."+cType), ptr(sdName, "_CM._sub."+cType),
	}
	checkExactly(t, "announcement", recordsOf([]*Message{ann}), want...)
	for _, r := range ann.Answers {
		unique := r.Type() != TypePTR
		if r.CacheFlush != unique {
			t.Errorf("cache-flush %v on %v", r.CacheFlush, r)
		}
		wantTTL := uint32(hostTTL) // RFC 6762 10: host-name records 120 s, others 75 min
		if r.Type() == TypePTR || r.Type() == TypeTXT {
			wantTTL = otherTTL
		}
		if r.TTL != wantTTL {
			t.Errorf("TTL %d on %v", r.TTL, r)
		}
		if a, ok := r.Data.(AAAA); ok && a.Addr != ll1 {
			t.Errorf("address %v", a.Addr)
		}
	}
	// Spec 4.3.1.3: with CM=0 there is no _CM subtype.
	s, err := CommissionableService(CommissionableParams{Instance: "A", TXT: CommissionableTXT{LongDiscriminator: 840}}, g.rnd)
	if err != nil || slices.Contains(s.Subtypes, "_CM") || !slices.Equal(s.Subtypes, []string{"_L840", "_S3"}) {
		t.Errorf("CM=0 subtypes %v %v", s.Subtypes, err)
	}
	s, _ = CommissionableService(CommissionableParams{Instance: "A", TXT: CommissionableTXT{
		LongDiscriminator: 840, CommissioningMode: 2, VendorID: dm.Some[uint16](123), DeviceType: dm.Some[uint32](266)}}, g.rnd)
	if !slices.Equal(s.Subtypes, []string{"_L840", "_S3", "_V123", "_T266", "_CM"}) {
		t.Errorf("4.3.1.14 subtypes %v", s.Subtypes)
	}
}

// Spec 4.3.2.9: an operational node resolves to host and port by an SRV query.
func TestSpecOperationalRecords(t *testing.T) {
	g := newRig(t, "B75AFB458ECD", ll1)
	g.add(OperationalService(0x87E1B004E235A130, 0x8FC7772401CD0696, 22222, CommonTXT{}))
	g.settle()
	inst := "87E1B004E235A130-8FC7772401CD0696._matter._tcp.local"
	got := recordsOf(g.ask(&Message{Questions: []Question{{Name: ParseName(inst), Type: TypeSRV, Class: ClassIN}}}))
	checkExactly(t, "SRV", got, srv(inst, "B75AFB458ECD.local", 22222), expect{typ: TypeAAAA, name: "B75AFB458ECD.local"})
}

// RFC 6762 7.1: a known answer with at least half our TTL suppresses it.
func TestRFC6762KnownAnswerSuppression(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	known := Record{Name: ParseName(opType), Class: ClassIN, TTL: otherTTL / 2, Data: PTR{Target: ParseName("x." + opType)}}
	q := &Message{Questions: []Question{{Name: ParseName(opType), Type: TypePTR, Class: ClassIN}}, Answers: []Record{known}}
	if got := g.ask(q); len(got) != 0 {
		t.Errorf("answered despite a known answer: %v", recordsOf(got))
	}
	q.Answers[0].TTL = otherTTL/2 - 1
	if got := g.ask(q); len(got) != 1 {
		t.Errorf("a stale known answer suppressed the reply")
	}
}

// RFC 6762 7.2: a truncated query waits for the known answers that follow.
func TestRFC6762TruncatedKnownAnswers(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	q := &Message{Truncated: true, Questions: []Question{{Name: ParseName(opType), Type: TypePTR, Class: ClassIN}}}
	b, _ := q.Pack()
	g.got = nil
	_ = g.q.Multicast(7, b)
	g.run(100 * time.Millisecond)
	if len(g.responses()) != 0 {
		t.Fatal("answered before the known answers could arrive")
	}
	more := &Message{Answers: []Record{{Name: ParseName(opType), Class: ClassIN, TTL: otherTTL, Data: PTR{Target: ParseName("x." + opType)}}}}
	b, _ = more.Pack()
	_ = g.q.Multicast(7, b)
	g.run(time.Second)
	if got := g.responses(); len(got) != 0 {
		t.Errorf("known answer in the follow-up packet ignored: %v", recordsOf(got))
	}
}

// RFC 6762 6: shared answers wait 20-120 ms; unique answers go at once.
func TestRFC6762ResponseDelay(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	send := func(q *Message) {
		b, _ := q.Pack()
		g.got = nil
		_ = g.q.Multicast(7, b)
	}
	send(&Message{Questions: []Question{{Name: ParseName(opType), Type: TypePTR, Class: ClassIN}}})
	g.run(15 * time.Millisecond)
	if len(g.responses()) != 0 {
		t.Error("shared answer sent within 20 ms")
	}
	g.run(120 * time.Millisecond)
	if len(g.responses()) != 1 {
		t.Error("shared answer not sent within 120 ms")
	}
	g.run(time.Second) // past the rate limit for the SRV sent as additional
	send(&Message{Questions: []Question{{Name: ParseName("x." + opType), Type: TypeSRV, Class: ClassIN}}})
	g.net.Flush()
	if len(g.responses()) != 1 {
		t.Error("unique answer delayed")
	}
}

// RFC 6762 5.4: a QU question is answered by unicast to the querier.
func TestRFC6762UnicastResponse(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	g.ask(&Message{Questions: []Question{{Name: ParseName("x." + opType), Type: TypeSRV, Class: ClassIN, Unicast: true}}})
	var uni, multi int
	for _, p := range g.net.TakeLog() {
		if p.From.Addr() == g.qAddr {
			continue
		}
		if p.Multicast {
			multi++
		} else if p.To == netip.AddrPortFrom(g.qAddr, Port) {
			uni++
		}
	}
	if uni != 1 || multi != 0 {
		t.Errorf("%d unicast, %d multicast", uni, multi)
	}
}

// RFC 6762 6.7: a query from a port other than 5353 gets a unicast reply with
// its ID and question, TTL at most 10 s and no cache-flush bit.
func TestRFC6762LegacyUnicast(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	q := &Message{ID: 0xBEEF, Questions: []Question{{Name: ParseName("x." + opType), Type: TypeSRV, Class: ClassIN}}}
	b, _ := q.Pack()
	from := netip.AddrPortFrom(g.qAddr, 40000)
	g.r.receive(Packet{Data: b, From: from, Iface: 1})
	g.net.Flush()
	log := g.net.TakeLog()
	if len(log) != 1 || log[0].Multicast || log[0].To != from {
		t.Fatalf("sent %+v", log)
	}
	m, _ := Parse(log[0].Data)
	if m.ID != 0xBEEF || len(m.Questions) != 1 || len(m.Answers) != 1 {
		t.Fatalf("reply %+v", m)
	}
	for _, r := range append(m.Answers, m.Additionals...) {
		if r.TTL > legacyTTL || r.CacheFlush {
			t.Errorf("record %v flush %v", r, r.CacheFlush)
		}
	}
}

// RFC 6762 6.1: a question for a type we do not have at our name gets an NSEC.
func TestRFC6762NegativeAnswer(t *testing.T) {
	g := newRig(t, "H", ll1) // IPv6 only
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	got := g.ask(&Message{Questions: []Question{{Name: ParseName("H.local"), Type: TypeA, Class: ClassIN}}})
	if len(got) != 1 || len(got[0].Answers) != 1 {
		t.Fatalf("got %v", got)
	}
	n, ok := got[0].Answers[0].Data.(NSEC)
	if !ok || !slices.Equal(n.Types, []uint16{TypeAAAA}) {
		t.Errorf("answer %v", got[0].Answers[0])
	}
}

// RFC 6762 10.1: removal sends the service's records with TTL 0; Close adds the host's.
func TestRFC6762Goodbye(t *testing.T) {
	g := newRig(t, "H", ll1)
	reg := g.add(Service{Instance: "x", Type: OperationalType, Port: 1, Subtypes: []string{"_I1"}})
	g.add(Service{Instance: "y", Type: OperationalType, Port: 2})
	g.settle()
	reg.Remove()
	ms := g.sent()
	if len(ms) != 1 {
		t.Fatalf("%d packets", len(ms))
	}
	for _, r := range ms[0].Answers {
		if r.TTL != 0 || r.Name.Equal(ParseName("H.local")) {
			t.Errorf("goodbye record %v", r)
		}
	}
	if !slices.ContainsFunc(ms[0].Answers, func(r Record) bool { return r.Type() == TypeSRV }) {
		t.Error("no SRV goodbye")
	}
	if got := g.ask(anyQuery(ParseName("x." + opType))); len(got) != 0 {
		t.Error("removed service still answered")
	}
	if err := g.r.Close(); err != nil {
		t.Fatal(err)
	}
	ms = g.sent()
	host := false
	for _, r := range ms[0].Answers {
		host = host || r.Name.Equal(ParseName("H.local"))
		if r.TTL != 0 {
			t.Errorf("close: %v", r)
		}
	}
	if !host {
		t.Error("no host goodbye on Close")
	}
}

// RFC 6762 6.2: answers carry only the addresses of the interface the query came on.
func TestRFC6762PerInterfaceAddresses(t *testing.T) {
	g := newRig(t, "H")
	g.host.SetInterfaces(
		MemInterface{Interface{Index: 1, Addrs: []netip.Addr{mustAddr("fe80::1"), mustAddr("192.168.1.10")}}, "lan"},
		MemInterface{Interface{Index: 2, Addrs: []netip.Addr{mustAddr("fe80::2")}}, "wifi"})
	_ = g.r.InterfacesChanged()
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	got := recordsOf(g.ask(&Message{Questions: []Question{{Name: ParseName("H.local"), Type: TypeANY, Class: ClassIN}}}))
	checkExactly(t, "lan", got, expect{typ: TypeAAAA, name: "H.local"}, expect{typ: TypeA, name: "H.local"})
	for _, r := range got {
		if a, ok := r.Data.(AAAA); ok && a.Addr != mustAddr("fe80::1") {
			t.Errorf("address of the other interface: %v", a.Addr)
		}
	}
}

// RFC 6762 8.4: a TXT change is announced; a dropped subtype gets a goodbye.
func TestRFC6762UpdateAnnounces(t *testing.T) {
	g := newRig(t, "H", ll1)
	s := Service{Instance: "x", Type: OperationalType, Port: 1, Subtypes: []string{"_IA"}, TXT: []string{"SII=1"}}
	reg := g.add(s)
	g.settle()
	s.TXT = []string{"SII=2"}
	s.Subtypes = nil
	if err := reg.Update(s); err != nil {
		t.Fatal(err)
	}
	ms := g.sent()
	if len(ms) != 2 {
		t.Fatalf("%d packets", len(ms))
	}
	if r := ms[0].Answers; len(r) != 2 || r[0].TTL != 0 || r[1].TTL != 0 {
		t.Errorf("goodbye %v", r)
	}
	found := false
	for _, r := range ms[1].Answers {
		if tx, ok := r.Data.(TXT); ok && slices.Equal(tx.Strings, []string{"SII=2"}) {
			found = true
		}
	}
	if !found {
		t.Error("new TXT not announced")
	}
	g.run(1100 * time.Millisecond)
	if announcements(g.sent()) != 1 {
		t.Error("update announced once only")
	}
}

// respondFromOther sends a response from the querier host.
func (g *rig) respondFromOther(recs ...Record) {
	b, err := (&Message{Response: true, Answers: recs}).Pack()
	if err != nil {
		g.t.Fatal(err)
	}
	_ = g.q.Multicast(7, b)
	g.net.Flush()
}

// RFC 6762 8.1 and 9, spec 4.3.1: a conflict while probing renames the
// commissionable instance; the new name is probed and announced.
func TestRFC6762ConflictWhileProbing(t *testing.T) {
	g := newRig(t, "H", ll1)
	reg := g.add(commissionableSvc(t, g, CommissionableParams{Instance: "DD200C20D25AE5F7", Port: 5540, TXT: CommissionableTXT{LongDiscriminator: 840, CommissioningMode: 1}}))
	g.run(300 * time.Millisecond)
	g.respondFromOther(Record{Name: ParseName("DD200C20D25AE5F7._matterc._udp.local"), Class: ClassIN, TTL: 120,
		Data: SRV{Port: 9, Target: ParseName("other.local")}})
	renamed := reg.Instance()
	if renamed == "DD200C20D25AE5F7" || !ValidCommissionableInstanceName(renamed) || len(g.events) != 1 {
		t.Fatalf("instance %s, events %v", renamed, g.events)
	}
	g.settle()
	got := recordsOf(g.ask(anyQuery(ParseName(renamed + "._matterc._udp.local"))))
	if len(got) == 0 {
		t.Error("renamed instance not answered")
	}
}

// RFC 6762 9: a conflicting TXT after announcing restarts probing under a new name;
// an operational name is kept and reported (spec 4.3.2.1 assumes it is unique).
func TestRFC6762ConflictAfterAnnounce(t *testing.T) {
	g := newRig(t, "H", ll1)
	reg := g.add(commissionableSvc(t, g, CommissionableParams{Instance: "AAAAAAAAAAAAAAAA", TXT: CommissionableTXT{LongDiscriminator: 1}}))
	op := g.add(opParams(1, 2))
	g.settle()
	g.respondFromOther(Record{Name: ParseName("AAAAAAAAAAAAAAAA._matterc._udp.local"), Class: ClassIN, TTL: 4500, Data: TXT{Strings: []string{"D=2"}}})
	if reg.Instance() == "AAAAAAAAAAAAAAAA" {
		t.Error("commissionable name kept after a conflict")
	}
	opName := OperationalInstanceName(1, 2)
	g.respondFromOther(Record{Name: ParseName(opName + "._matter._tcp.local"), Class: ClassIN, TTL: 120, Data: SRV{Port: 9, Target: ParseName("o.local")}})
	if op.Instance() != opName || !slices.Contains(g.events, opName+">") {
		t.Errorf("operational: %s, events %v", op.Instance(), g.events)
	}
	// Our own records heard back are no conflict.
	before := len(g.events)
	g.respondFromOther(Record{Name: ParseName("H.local"), Class: ClassIN, TTL: 120, Data: AAAA{Addr: ll1}})
	if len(g.events) != before {
		t.Errorf("own record taken as a conflict: %v", g.events)
	}
}

// RFC 6762 9: another host claiming our host name with another address renames the host.
func TestRFC6762HostConflict(t *testing.T) {
	g := newRig(t, "B75AFB458ECD", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	g.respondFromOther(Record{Name: ParseName("B75AFB458ECD.local"), Class: ClassIN, CacheFlush: true, TTL: 120, Data: AAAA{Addr: mustAddr("fe80::bad")}})
	h := g.r.HostName()
	if h == "B75AFB458ECD" || len(h) != 12 {
		t.Fatalf("host %s", h)
	}
	g.settle()
	got := recordsOf(g.ask(anyQuery(ParseName("x._matter._tcp.local"))))
	checkExactly(t, "after rename", got, srv("x._matter._tcp.local", h+".local", 1), txt("x._matter._tcp.local"), expect{typ: TypeAAAA, name: h + ".local"})
}

// RFC 6762 8.2: simultaneous probes; the lexicographically later data wins, the
// loser waits a second and probes again; identical data (our own probe) is no conflict.
func TestRFC6762ProbeTieBreak(t *testing.T) {
	probe := func(g *rig, port uint16) {
		inst := ParseName("x._matter._tcp.local")
		m := &Message{
			Questions:   []Question{{Name: inst, Type: TypeANY, Class: ClassIN, Unicast: true}},
			Authorities: []Record{{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: port, Target: ParseName("Z.local")}}},
		}
		b, _ := m.Pack()
		_ = g.q.Multicast(7, b)
		g.net.Flush()
	}
	// Ours: SRV port 5540 to H.local. Theirs with port 1 sorts first: we win.
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 5540})
	g.run(300 * time.Millisecond)
	probe(g, 1)
	g.run(2 * time.Second)
	if announcements(g.sent()) == 0 {
		t.Error("winner did not announce")
	}
	// Theirs with port 65000 sorts later: we lose, wait 1 s and probe again from the start.
	g = newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 5540})
	g.run(300 * time.Millisecond)
	g.sent()
	probe(g, 65000)
	g.run(900 * time.Millisecond)
	ms := g.sent()
	for _, m := range ms {
		if m.Response && len(m.Answers) > 0 && slices.ContainsFunc(m.Answers, func(r Record) bool { return r.Type() == TypeSRV }) {
			t.Error("loser announced within a second")
		}
	}
	g.run(3 * time.Second)
	if announcements(g.sent()) == 0 {
		t.Error("loser never announced after the delay")
	}
	if got := compareRecordSets(nil, nil); got != 0 {
		t.Error("identical sets")
	}
}

// RFC 6762 8.1: after 15 conflicts in 10 s the next probe waits 5 s.
func TestRFC6762ConflictRateLimit(t *testing.T) {
	g := newRig(t, "H", ll1)
	reg := g.add(Service{Instance: "x", Type: CommissionableType, Port: 1, Rename: func() string { return "x" }})
	g.run(300 * time.Millisecond)
	for range conflictLimit {
		g.respondFromOther(Record{Name: ParseName("x._matterc._udp.local"), Class: ClassIN, TTL: 120, Data: SRV{Port: 9, Target: ParseName("o.local")}})
	}
	g.net.TakeLog()
	g.run(4 * time.Second)
	if n := probes(g.sent()); n != 0 {
		t.Errorf("%d probes within the 5 s pause", n)
	}
	g.run(3 * time.Second)
	if n := probes(g.sent()); n == 0 {
		t.Error("no probes after the pause")
	}
	_ = reg
}

// RFC 6762 6: a record is multicast on an interface at most once a second, or
// every 250 ms when answering a probe.
func TestRFC6762MulticastRateLimit(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	inst := ParseName("x." + opType)
	srvQ := packed(t, &Message{Questions: []Question{{Name: inst, Type: TypeSRV, Class: ClassIN}}})
	probeQ := packed(t, &Message{
		Questions:   []Question{{Name: inst, Type: TypeANY, Class: ClassIN}},
		Authorities: []Record{{Name: inst, Class: ClassIN, TTL: 120, Data: SRV{Port: 9, Target: ParseName("o.local")}}},
	})
	count := func(q []byte, wait time.Duration) int {
		g.sent()
		_ = g.q.Multicast(7, q)
		g.run(wait)
		return announcements(g.sent())
	}
	if n := count(srvQ, 300*time.Millisecond); n != 1 {
		t.Fatalf("first answer: %d", n)
	}
	if n := count(srvQ, 300*time.Millisecond); n != 0 {
		t.Errorf("SRV multicast again within a second: %d", n)
	}
	if n := count(probeQ, 100*time.Millisecond); n != 1 {
		t.Errorf("probe 600 ms later not answered: %d", n)
	}
	if n := count(probeQ, 100*time.Millisecond); n != 0 {
		t.Errorf("probe answered again within 250 ms: %d", n)
	}
	if n := count(srvQ, time.Second); n != 0 {
		t.Errorf("SRV answered 200 ms after the probe answer: %d", n)
	}
	if n := count(srvQ, 100*time.Millisecond); n != 1 {
		t.Errorf("SRV not answered after a second: %d", n)
	}
}

// Review item 5: WatchInterfaces notices a new interface and announces there.
func TestWatchInterfaces(t *testing.T) {
	g := newRig(t, "H", ll1)
	g.add(Service{Instance: "x", Type: OperationalType, Port: 1})
	g.settle()
	stop := g.r.WatchInterfaces(10 * time.Second)
	defer stop()
	g.run(25 * time.Second)
	if n := len(g.net.TakeLog()); n != 0 {
		t.Errorf("%d packets with unchanged interfaces", n)
	}
	g.host.SetInterfaces(
		MemInterface{Interface{Index: 1, Addrs: []netip.Addr{ll1}}, "lan"},
		MemInterface{Interface{Index: 2, Addrs: []netip.Addr{mustAddr("fe80::2")}}, "wifi"})
	g.run(10 * time.Second)
	n := 0
	for _, p := range g.net.TakeLog() {
		if p.Link == "wifi" {
			n++
		}
	}
	if n == 0 {
		t.Error("no announcement on the new interface")
	}
}

// Review item 9: after a conflict rename, Update with the name the caller first
// gave keeps the new name and does not probe the old one again.
func TestUpdateKeepsConflictName(t *testing.T) {
	g := newRig(t, "H", ll1)
	s := commissionableSvc(t, g, CommissionableParams{Instance: "AAAAAAAAAAAAAAAA", TXT: CommissionableTXT{LongDiscriminator: 1}})
	reg := g.add(s)
	g.settle()
	g.respondFromOther(Record{Name: ParseName("AAAAAAAAAAAAAAAA._matterc._udp.local"), Class: ClassIN, TTL: 4500, Data: TXT{Strings: []string{"D=2"}}})
	renamed := reg.Instance()
	g.settle()
	s.TXT = []string{"D=1", "CM=1"}
	if err := reg.Update(s); err != nil {
		t.Fatal(err)
	}
	if reg.Instance() != renamed {
		t.Fatalf("instance %s, want %s", reg.Instance(), renamed)
	}
	if n := probes(g.sent()); n != 0 {
		t.Errorf("%d probes after a TXT update", n)
	}
}

package mdns

// Ports of connectedhomeip src/lib/dnssd/minimal_mdns/tests/{TestQueryReplyFilter,
// TestResponseSender,TestAdvertiser}.cpp at commit 3e201930b3019c69194a6cc46f3505584dffdde0
// (vendored in third_party/connectedhomeip/dnssd-tests). CHIP checks replies with
// CheckOnlyServer.h: every expected record once, answers and additionals counted
// together, TXT entries as a set; checkExactly does the same, NSEC left out.

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// TestQueryReplyFilter.cpp:40 and :76
func TestCHIPQueryReplyFilter(t *testing.T) {
	name1 := Name{"some", "local"}
	name2 := Name{"something", "else"}
	name3 := Name{"more", "specific", "some", "local"}
	name4 := Name{"this", "is", "a", "test"}
	a := func(n Name) Record { return Record{Name: n, Class: ClassIN, Data: A{Addr: mustAddr("10.0.0.1")}} }
	q := func(typ, class uint16, n Name) Question { return Question{Name: n, Type: typ, Class: class} }
	accept := []Question{q(TypeANY, ClassANY, name1), q(TypeA, ClassANY, name1), q(TypeANY, ClassIN, name1), q(TypeA, ClassIN, name1)}
	for _, x := range accept {
		if !matches(x, a(name1)) {
			t.Errorf("rejected %+v", x)
		}
	}
	for _, n := range []Name{name2, name3, name4} {
		if matches(q(TypeANY, ClassANY, name1), a(n)) {
			t.Errorf("name %v accepted", n)
		}
	}
	for _, typ := range []uint16{TypeAAAA, TypeSRV, TypePTR} {
		if matches(q(typ, ClassANY, name1), a(name1)) {
			t.Errorf("type %d accepted", typ)
		}
	}
	// :76 TestLongerQueryPath
	if matches(q(TypeANY, ClassANY, name3), a(name1)) || !matches(q(TypeANY, ClassANY, name3), a(name3)) {
		t.Error("longer query path")
	}
}

// commonService is CHIP's CommonTestElements(tag) as a DNS-SD service: CHIP's free
// names <tag>.service and <tag>.instance become _<tag>._udp.local and inst.<that>.
func commonService(tag string) (Service, string, string) {
	typ := "_" + tag + "._udp.local"
	return Service{Instance: "inst", Type: Name{"_" + tag, "_udp"}, Port: 54, TXT: []string{"L1=something", "L2=other"}}, typ, "inst." + typ
}

const rigHost = "0102030405060708"

// TestResponseSender.cpp:97, :116, :138, :163, :187, :210, :234
func TestCHIPResponseSender(t *testing.T) {
	g := newRig(t, rigHost)
	host := rigHost + ".local"
	// :234 NoQueryResponder: nothing registered, nothing sent.
	svc, typ, inst := commonService("test")
	for _, n := range []Name{ServicesName, ParseName(typ), ParseName(inst)} {
		if got := g.ask(anyQuery(n)); len(got) != 0 {
			t.Errorf("NoQueryResponder: %d replies to %v", len(got), n)
		}
	}
	g.add(svc)
	g.settle()
	// :97, :116, :163: ANY on the instance gives SRV and TXT, never the PTR.
	checkExactly(t, "ANY instance", recordsOf(g.ask(anyQuery(ParseName(inst)))),
		srv(inst, host, 54), txt(inst, "L1=something", "L2=other"))
	// :138: ANY on the service name gives the PTR with SRV and TXT as additionals.
	checkExactly(t, "ANY service", recordsOf(g.ask(anyQuery(ParseName(typ)))),
		ptr(typ, inst), srv(inst, host, 54), txt(inst, "L1=something", "L2=other"))
	// :187: SRV on the instance gives the SRV only (and host records, none here).
	checkExactly(t, "SRV instance", recordsOf(g.ask(&Message{Questions: []Question{{Name: ParseName(inst), Type: TypeSRV, Class: ClassIN}}})),
		srv(inst, host, 54))
	// :210: the service listing has one PTR.
	checkExactly(t, "listing", recordsOf(g.ask(anyQuery(ServicesName))), ptr("_services._dns-sd._udp.local", typ))
}

// TestResponseSender.cpp:254 AddManyQueryResponders: at least 7 services (5 fabrics
// as the spec minimum, commissionable, commissioner); re-adding is CHIP-specific.
func TestCHIPAddManyServices(t *testing.T) {
	g := newRig(t, rigHost)
	for i := range 7 {
		g.add(Service{Instance: fmt.Sprintf("i%d", i), Type: OperationalType, Port: 1})
	}
	g.settle()
	if got := len(recordsOf(g.ask(anyQuery(ParseName("_matter._tcp.local"))))); got != 7*3 {
		t.Errorf("%d records for 7 services", got)
	}
}

// TestResponseSender.cpp:290 and :322: two services, each answered on its own.
func TestCHIPResponseSenderMultiple(t *testing.T) {
	g := newRig(t, rigHost)
	host := rigHost + ".local"
	s1, typ1, _ := commonService("test1")
	s2, typ2, inst2 := commonService("test2")
	g.add(s1)
	g.add(s2)
	g.settle()
	checkExactly(t, "instance 2", recordsOf(g.ask(anyQuery(ParseName(inst2)))),
		srv(inst2, host, 54), txt(inst2, "L1=something", "L2=other"))
	checkExactly(t, "listing", recordsOf(g.ask(anyQuery(ServicesName))),
		ptr("_services._dns-sd._udp.local", typ1), ptr("_services._dns-sd._udp.local", typ2))
}

// TestAdvertiser.cpp vectors (lines 106-286 of the file).
const (
	sdName      = "_services._dns-sd._udp.local"
	opType      = "_matter._tcp.local"
	opInstance1 = "BEEFBEEFF00DF00D-1111222233334444._matter._tcp.local"
	opInstance2 = "5555666677778888-1212343456567878._matter._tcp.local"
	opSub1      = "_IBEEFBEEFF00DF00D._sub._matter._tcp.local"
	opSub2      = "_I5555666677778888._sub._matter._tcp.local"
	cType       = "_matterc._udp.local"
	chipPort    = 5540
)

func opParams1() Service {
	return OperationalService(0xBEEFBEEFF00DF00D, 0x1111222233334444, chipPort, CommonTXT{
		SessionIdleInterval:    dm.Some(32 * time.Millisecond),
		SessionActiveInterval:  dm.Some(30 * time.Millisecond),
		SessionActiveThreshold: dm.Some(4000 * time.Millisecond), // CHIP's default SAT
		TCPClient:              true,
		TCPServer:              true,
	})
}

func opParams(cfid, node uint64) Service {
	return OperationalService(cfid, node, chipPort, CommonTXT{})
}

// TestAdvertiser.cpp:272 OperationalAdverts
func TestCHIPAdvertiserOperational(t *testing.T) {
	g := newRig(t, rigHost)
	host := rigHost + ".local"
	reg1 := g.add(opParams1())
	g.settle()
	txt1 := txt(opInstance1, "SII=32", "SAI=30", "SAT=4000", "T=6")
	checkExactly(t, "_services", recordsOf(g.ask(anyQuery(ServicesName))), ptr(sdName, opType), ptr(sdName, opSub1))
	checkExactly(t, "_matter._tcp", recordsOf(g.ask(anyQuery(ParseName(opType)))),
		ptr(opType, opInstance1), srv(opInstance1, host, chipPort), txt1)
	checkExactly(t, "instance", recordsOf(g.ask(anyQuery(ParseName(opInstance1)))), srv(opInstance1, host, chipPort), txt1)
	// Advertising the same parameters again gives no duplicates.
	if err := reg1.Update(opParams1()); err != nil {
		t.Fatal(err)
	}
	g.settle()
	checkExactly(t, "_services again", recordsOf(g.ask(anyQuery(ServicesName))), ptr(sdName, opType), ptr(sdName, opSub1))
	checkExactly(t, "_matter._tcp again", recordsOf(g.ask(anyQuery(ParseName(opType)))),
		ptr(opType, opInstance1), srv(opInstance1, host, chipPort), txt1)
	// A second fabric. CHIP lists _matter._tcp twice in the enumeration; we list it once.
	g.add(opParams(0x5555666677778888, 0x1212343456567878))
	g.settle()
	checkExactly(t, "_services two fabrics", recordsOf(g.ask(anyQuery(ServicesName))),
		ptr(sdName, opType), ptr(sdName, opSub1), ptr(sdName, opSub2))
	checkExactly(t, "_matter._tcp two fabrics", recordsOf(g.ask(anyQuery(ParseName(opType)))),
		ptr(opType, opInstance1), srv(opInstance1, host, chipPort), txt1,
		ptr(opType, opInstance2), srv(opInstance2, host, chipPort), txt(opInstance2))
	checkExactly(t, "instance 1", recordsOf(g.ask(anyQuery(ParseName(opInstance1)))), srv(opInstance1, host, chipPort), txt1)
	checkExactly(t, "instance 2", recordsOf(g.ask(anyQuery(ParseName(opInstance2)))), srv(opInstance2, host, chipPort), txt(opInstance2))
	// At least 5 fabrics (spec minimum).
	for _, id := range []uint64{0x3333333333333333, 0x4444444444444444, 0x5555555555555555} {
		g.add(opParams(id, id))
	}
	g.settle()
	if n := len(recordsOf(g.ask(anyQuery(ParseName(opType))))); n != 5*3 {
		t.Errorf("5 fabrics: %d records", n)
	}
}

// TestAdvertiser.cpp:395 AnnouncesOnAnEndpointAddedLater
func TestCHIPAdvertiserAnnouncesOnNewInterface(t *testing.T) {
	g := newRig(t, rigHost, mustAddr("fe80::1"))
	g.add(opParams1())
	g.settle()
	g.host.SetInterfaces(
		MemInterface{Interface{Index: 1, Name: "eth0", Addrs: []netip.Addr{mustAddr("fe80::1")}}, "lan"},
		MemInterface{Interface{Index: 1234, Name: "wlan0", Addrs: []netip.Addr{mustAddr("fe80::2")}}, "wifi"})
	if err := g.r.InterfacesChanged(); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range g.net.TakeLog() {
		if p.Multicast && p.Link == "wifi" {
			n++
		}
	}
	if n == 0 {
		t.Error("no announcement on the new interface")
	}
}

func commissionableSvc(t *testing.T, g *rig, p CommissionableParams) Service {
	t.Helper()
	s, err := CommissionableService(p, g.rnd)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func largeBasic() CommissionableParams {
	return CommissionableParams{
		Port:               chipPort,
		ShortDiscriminator: dm.Some[uint8](2),
		TXT: CommissionableTXT{
			LongDiscriminator:  22,
			VendorID:           dm.Some[uint16](555),
			ProductID:          dm.Some[uint16](897),
			DeviceType:         dm.Some[uint32](70000),
			CommissioningMode:  1,
			DeviceName:         "testy-test",
			PairingHint:        dm.Some[uint16](3),
			PairingInstruction: "Pair me",
			RotatingID:         []byte("id_that_spins"),
		},
	}
}

// CHIP passes the rotating ID as text "id_that_spins"; we take octets and write hex (spec 4.3.1.10).
var riHex = fmt.Sprintf("RI=%X", "id_that_spins")

func largeEnhanced() CommissionableParams {
	p := largeBasic()
	p.TXT.CommissioningMode = 2
	p.TXT.ICDLongIdle = dm.Some(false)
	p.TXT.SessionIdleInterval = dm.Some(3600000 * time.Millisecond)
	p.TXT.SessionActiveInterval = dm.Some(3600005 * time.Millisecond) // over the limit, clamped
	p.TXT.SessionActiveThreshold = dm.Some(65535 * time.Millisecond)
	return p
}

var commissionableSubs = []expect{
	ptr(sdName, cType), ptr(sdName, "_L22._sub."+cType), ptr(sdName, "_S2._sub."+cType),
	ptr(sdName, "_CM._sub."+cType), ptr(sdName, "_V555._sub."+cType), ptr(sdName, "_T70000._sub."+cType),
}

// TestAdvertiser.cpp:415 CommissionableAdverts
func TestCHIPAdvertiserCommissionable(t *testing.T) {
	g := newRig(t, rigHost)
	host := rigHost + ".local"
	small := commissionableSvc(t, g, CommissionableParams{
		Port: chipPort, TXT: CommissionableTXT{LongDiscriminator: 0xFFE},
		ShortDiscriminator: dm.Some[uint8](0xF),
	})
	reg := g.add(small)
	g.settle()
	inst := reg.Instance() + "." + cType
	checkExactly(t, "_services small", recordsOf(g.ask(anyQuery(ServicesName))),
		ptr(sdName, cType), ptr(sdName, "_L4094._sub."+cType), ptr(sdName, "_S15._sub."+cType))
	txtSmall := txt(inst, "CM=0", "D=4094")
	checkExactly(t, "_matterc small", recordsOf(g.ask(anyQuery(ParseName(cType)))),
		ptr(cType, inst), srv(inst, host, chipPort), txtSmall)
	checkExactly(t, "instance small", recordsOf(g.ask(anyQuery(ParseName(inst)))), srv(inst, host, chipPort), txtSmall)

	basic := commissionableSvc(t, g, largeBasic())
	basic.Instance = reg.Instance() // the advertiser keeps its instance name
	if err := reg.Update(basic); err != nil {
		t.Fatal(err)
	}
	g.settle()
	txtBasic := txt(inst, "D=22", "VP=555+897", "CM=1", "DT=70000", "DN=testy-test", riHex, "PI=Pair me", "PH=3")
	checkExactly(t, "_services basic", recordsOf(g.ask(anyQuery(ServicesName))), commissionableSubs...)
	checkExactly(t, "_matterc basic", recordsOf(g.ask(anyQuery(ParseName(cType)))), ptr(cType, inst), srv(inst, host, chipPort), txtBasic)
	checkExactly(t, "instance basic", recordsOf(g.ask(anyQuery(ParseName(inst)))), srv(inst, host, chipPort), txtBasic)

	enhanced := commissionableSvc(t, g, largeEnhanced())
	enhanced.Instance = reg.Instance()
	if err := reg.Update(enhanced); err != nil {
		t.Fatal(err)
	}
	g.settle()
	txtEnh := txt(inst, "D=22", "VP=555+897", "CM=2", "DT=70000", "DN=testy-test", riHex, "PI=Pair me", "PH=3",
		"SAI=3600000", "SII=3600000", "SAT=65535", "ICD=0")
	checkExactly(t, "_services enhanced", recordsOf(g.ask(anyQuery(ServicesName))), commissionableSubs...)
	checkExactly(t, "_matterc enhanced", recordsOf(g.ask(anyQuery(ParseName(cType)))), ptr(cType, inst), srv(inst, host, chipPort), txtEnh)
	checkExactly(t, "instance enhanced", recordsOf(g.ask(anyQuery(ParseName(inst)))), srv(inst, host, chipPort), txtEnh)

	// ICD as LIT (CHIP_CONFIG_ENABLE_ICD_SERVER): SII is left out; no RI in CHIP's parameters.
	lit := largeEnhanced()
	lit.TXT.ICDLongIdle = dm.Some(true)
	lit.TXT.RotatingID = nil
	lit.TXT.SessionActiveInterval = dm.Some(3600000 * time.Millisecond)
	litSvc := commissionableSvc(t, g, lit)
	litSvc.Instance = reg.Instance()
	if err := reg.Update(litSvc); err != nil {
		t.Fatal(err)
	}
	g.settle()
	txtLit := txt(inst, "D=22", "VP=555+897", "CM=2", "DT=70000", "DN=testy-test", "PI=Pair me", "PH=3", "SAI=3600000", "SAT=65535", "ICD=1")
	checkExactly(t, "_matterc LIT", recordsOf(g.ask(anyQuery(ParseName(cType)))), ptr(cType, inst), srv(inst, host, chipPort), txtLit)
	checkExactly(t, "instance LIT", recordsOf(g.ask(anyQuery(ParseName(inst)))), srv(inst, host, chipPort), txtLit)
}

// TestAdvertiser.cpp:549 CommissionableAndOperationalAdverts
func TestCHIPAdvertiserBoth(t *testing.T) {
	g := newRig(t, rigHost)
	host := rigHost + ".local"
	g.add(opParams1())
	g.add(opParams(0x5555666677778888, 0x1212343456567878))
	reg := g.add(commissionableSvc(t, g, largeEnhanced()))
	g.settle()
	inst := reg.Instance() + "." + cType
	txt1 := txt(opInstance1, "SII=32", "SAI=30", "SAT=4000", "T=6")
	txtEnh := txt(inst, "D=22", "VP=555+897", "CM=2", "DT=70000", "DN=testy-test", riHex, "PI=Pair me", "PH=3",
		"SAI=3600000", "SII=3600000", "SAT=65535", "ICD=0")
	checkExactly(t, "_services", recordsOf(g.ask(anyQuery(ServicesName))),
		append([]expect{ptr(sdName, opType), ptr(sdName, opSub1), ptr(sdName, opSub2)}, commissionableSubs...)...)
	checkExactly(t, "_matter._tcp", recordsOf(g.ask(anyQuery(ParseName(opType)))),
		ptr(opType, opInstance1), srv(opInstance1, host, chipPort), txt1,
		ptr(opType, opInstance2), srv(opInstance2, host, chipPort), txt(opInstance2))
	checkExactly(t, "_matterc", recordsOf(g.ask(anyQuery(ParseName(cType)))), ptr(cType, inst), srv(inst, host, chipPort), txtEnh)
	checkExactly(t, "op instance 1", recordsOf(g.ask(anyQuery(ParseName(opInstance1)))), srv(opInstance1, host, chipPort), txt1)
	checkExactly(t, "op instance 2", recordsOf(g.ask(anyQuery(ParseName(opInstance2)))), srv(opInstance2, host, chipPort), txt(opInstance2))
	checkExactly(t, "commissionable instance", recordsOf(g.ask(anyQuery(ParseName(inst)))), srv(inst, host, chipPort), txtEnh)
}

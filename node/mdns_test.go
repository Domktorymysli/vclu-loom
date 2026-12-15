package node_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/node"
)

// The node's records on mDNS (4.3): a browser sees _matterc._udp while the window is
// open, _matter._tcp of the fabric after commissioning, and neither after RemoveFabric.
func TestSpecMDNSRecords(t *testing.T) {
	mclk := clock.NewFake(stacktest.Epoch)
	mnet := mdns.NewMemNetwork()
	devHost := mnet.NewHost(mdns.MemInterface{Interface: mdns.Interface{Index: 1, Name: "eth0",
		Addrs: []netip.Addr{netip.MustParseAddr("fe80::d")}}, Link: "lan"})
	ctlHost := mnet.NewHost(mdns.MemInterface{Interface: mdns.Interface{Index: 2, Name: "en0",
		Addrs: []netip.Addr{netip.MustParseAddr("fe80::c")}}, Link: "lan"})
	resp, err := mdns.NewResponder(mdns.ResponderConfig{Network: devHost, Clock: mclk, HostName: "0A0B0C0D0E0F"})
	if err != nil {
		t.Fatal(err)
	}
	br, err := mdns.NewBrowser(mdns.BrowserConfig{Network: ctlHost, Clock: mclk})
	if err != nil {
		t.Fatal(err)
	}
	settle := func() {
		for range 1200 { // 6 s in 5 ms steps: probing, announcing, queries, goodbyes
			mclk.Advance(5 * time.Millisecond)
			mnet.Flush()
		}
	}
	r := newRig(t, func(c *node.Config) { c.Advertiser = node.NewMDNS(resp, 5540, nil) })

	commType := mdns.CommissionableType.Append("local")
	stopC := br.Browse(commType)
	settle()
	ins := br.Instances(commType)
	if len(ins) != 1 || ins[0].Port != 5540 {
		t.Fatalf("commissionable: %+v", ins)
	}
	if txt := ins[0].Commissionable(); txt.LongDiscriminator != 3840 || txt.CommissioningMode != 1 || txt.VendorID.Or(0) != 0xFFF1 {
		t.Fatalf("TXT %+v", txt)
	}
	byDisc, _ := mdns.ServiceName(mdns.Filter{Type: mdns.FilterLongDiscriminator, Code: 3840}, mdns.Commissionable)
	stopD := br.Browse(byDisc)
	settle()
	if len(br.Instances(byDisc)) != 1 {
		t.Fatal("not found by the _L3840 subtype")
	}

	r.commission()
	cs, err := r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	var done gc.CommissioningCompleteResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	f := r.devN.Fabrics().Get(1)
	opType := mdns.OperationalType.Append("local")
	stopO := br.Browse(opType)
	settle()
	ops := br.Instances(opType)
	if len(ops) != 1 || ops[0].Label() != mdns.OperationalInstanceName(f.CompressedID(), f.NodeID()) {
		t.Fatalf("operational: %+v", ops)
	}
	if len(br.Instances(commType)) != 0 {
		t.Fatal("commissionable record kept after the window closed")
	}
	var nr oc.NOCResponse
	r.response(r.invoke(cs, oc.ID, uint32(oc.CommandRemoveFabric), &oc.RemoveFabricRequest{FabricIndex: 1}, false), &nr)
	settle()
	if ops := br.Instances(opType); len(ops) != 0 {
		t.Fatalf("operational record kept after RemoveFabric: %+v", ops)
	}
	stopC()
	stopD()
	stopO()
	_ = fabric.MaxIndex
}

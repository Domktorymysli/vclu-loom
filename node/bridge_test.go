package node_test

// The bridge package over the whole stack in memory: a commissioned node with an
// Aggregator and bridged devices; a controller over CASE subscribes, reads and commands
// while devices are added, renamed, made unreachable and removed (spec 9.12.6, 9.12.7,
// 9.13.7.2, 9.2.10), and reads 100 devices with a wildcard (8.4, read caps).

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/bridge"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	brbinfo "github.com/Domktorymysli/vclu-loom/clusters/bridgeddevicebasicinformation"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	tm "github.com/Domktorymysli/vclu-loom/clusters/temperaturemeasurement"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/node"
)

type bridgeRig struct {
	*lightRig // its helpers: subscribe, wait, cmd on endpoint 1 are not used for devices
	br        *bridge.Bridge
	plugs     map[string]*devices.OnOff
	temps     map[string]*devices.Measurement
	setup     func(*bridgeRig) // the devices the application declares at each start
	tt        *testing.T
}

func inline(f func()) { f() }

// addPlug and addTemp add a device; they work before and after commissioning.
func (b *bridgeRig) addPlug(uid, name string) uint16 {
	b.tt.Helper()
	env, err := b.br.Env(uid)
	if err != nil {
		b.tt.Fatal(err)
	}
	env.Go, env.Post = inline, inline
	p := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{})
	if _, err := b.br.Add(bridge.Device{UniqueID: uid, Name: name}, p.Endpoint); err != nil {
		b.tt.Fatal(err)
	}
	b.plugs[uid] = p
	return p.ID
}

func (b *bridgeRig) addTemp(uid, name string) uint16 {
	b.tt.Helper()
	env, err := b.br.Env(uid)
	if err != nil {
		b.tt.Fatal(err)
	}
	env.Go, env.Post = inline, inline
	s, err := devices.NewTemperatureSensor(env, devices.SensorConfig{})
	if err != nil {
		b.tt.Fatal(err)
	}
	if _, err := b.br.Add(bridge.Device{UniqueID: uid, Name: name}, s.Endpoint); err != nil {
		b.tt.Fatal(err)
	}
	b.temps[uid] = s
	return s.ID
}

func newBridgeRig(t *testing.T, setup func(*bridgeRig)) *bridgeRig {
	b := &bridgeRig{setup: setup, tt: t}
	b.lightRig = &lightRig{}
	b.rig = newRigWith(t, func(n *node.Node) {
		var err error
		if b.br, err = bridge.New(n, bridge.Config{}); err != nil {
			t.Fatal(err)
		}
		b.plugs, b.temps = map[string]*devices.OnOff{}, map[string]*devices.Measurement{}
		if b.setup != nil {
			b.setup(b)
		}
	})
	b.cs = b.commissioned()
	return b
}

// list decodes a list of unsigned values (PartsList).
func uints(t *testing.T, a im.AttributeReport) []uint64 {
	var out []uint64
	for _, c := range value(t, a).Children {
		out = append(out, c.Uint)
	}
	return out
}

// parts returns the PartsList values reported for endpoint e, in order.
func partsReports(t *testing.T, reps []im.AttributeReport, e uint16) [][]uint64 {
	var out [][]uint64
	for _, a := range reps {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == desc.ID && a.Data.Path.Endpoint.Or(0xFFFF) == e && !a.Data.Path.ListIndex.Present() {
			out = append(out, uints(t, a))
		}
	}
	return out
}

func u64(ids ...uint16) []uint64 {
	var out []uint64
	for _, i := range ids {
		out = append(out, uint64(i))
	}
	return out
}

// A subscriber to both PartsLists, the bridged devices' NodeLabel and Reachable and
// endpoint 0's ConfigurationVersion sees each runtime change (9.12.6, 9.12.7, 9.13.5.2);
// a command reaches a device added after the subscription.
func TestBridgeRuntimeChanges(t *testing.T) {
	b := newBridgeRig(t, func(b *bridgeRig) {
		b.addPlug("CLU212345678.DOU0001", "Kitchen")
		b.addTemp("CLU212345678.TMP0001", "Hall")
	})
	sub := b.subscribe(0, 60,
		attr(0, desc.ID, uint32(desc.AttributePartsList)),
		attr(1, desc.ID, uint32(desc.AttributePartsList)),
		attr(0, bi.ID, uint32(bi.AttributeConfigurationVersion)),
		im.AttributePath{Cluster: dm.Some(brbinfo.ID), Attribute: dm.Some(uint32(brbinfo.AttributeNodeLabel))},
		im.AttributePath{Cluster: dm.Some(brbinfo.ID), Attribute: dm.Some(uint32(brbinfo.AttributeReachable))})
	b.wait(5 * time.Second)
	sub.take()
	if got := partsReports(t, b.read(b.cs, attr(1, desc.ID, uint32(desc.AttributePartsList))), 1); len(got) != 1 || !slices.Equal(got[0], u64(2, 3)) {
		t.Fatalf("Aggregator PartsList %v", got)
	}
	// Route every later report to sub, whatever exchange it comes on.
	b.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })

	// Add at runtime: both PartsLists and ConfigurationVersion in one report (9.2.11).
	ep := b.addPlug("CLU212345678.DOU0002", "Garage")
	b.wait(100 * time.Millisecond)
	reps := sub.take()
	got := attrReports(reps)
	if ep != 4 || !slices.Equal(last(partsReports(t, got, 1)), u64(2, 3, 4)) || !slices.Equal(last(partsReports(t, got, 0)), u64(1, 2, 3, 4)) {
		t.Errorf("after Add (endpoint %d): root %v, Aggregator %v", ep, partsReports(t, got, 0), partsReports(t, got, 1))
	}
	if !sameReport(reps, func(a im.AttributeReport) bool { return a.Data != nil && a.Data.Path.Cluster.Or(0) == bi.ID },
		func(a im.AttributeReport) bool { return a.Data != nil && a.Data.Path.Endpoint.Or(0) == 1 }) {
		t.Error("ConfigurationVersion and the Aggregator's PartsList not in one report")
	}
	if label := labels(t, got)[ep]; label != "Garage" {
		t.Errorf("NodeLabel of the new device: %q (%v)", label, labels(t, got))
	}

	// The new device answers a command.
	if st := b.cmdOn(ep, oo.ID, uint32(oo.CommandOn)); st != im.Success || !b.plugs["CLU212345678.DOU0002"].OnOff.OnOff() {
		t.Errorf("On to the new device: %v", st)
	}
	b.wait(100 * time.Millisecond)
	sub.take()

	// Rename and Reachable.
	if err := b.br.Rename("CLU212345678.DOU0001", "Kuchnia"); err != nil {
		t.Fatal(err)
	}
	if err := b.br.SetReachable("CLU212345678.TMP0001", false); err != nil {
		t.Fatal(err)
	}
	b.wait(100 * time.Millisecond)
	got = attrReports(sub.take())
	if labels(t, got)[2] != "Kuchnia" {
		t.Errorf("rename not reported: %v", labels(t, got))
	}
	sawUnreachable := slices.ContainsFunc(got, func(a im.AttributeReport) bool {
		return a.Data != nil && a.Data.Path.Endpoint.Or(0) == 3 && a.Data.Path.Attribute.Or(0) == uint32(brbinfo.AttributeReachable) && !value(t, a).Bool
	})
	if !sawUnreachable {
		t.Error("Reachable false not reported")
	}
	evs := b.readEvents(b.cs, im.EventPath{Endpoint: dm.Some[uint16](3), Cluster: dm.Some(brbinfo.ID), Event: dm.Some(uint32(brbinfo.EventReachableChanged))})
	if len(evs) != 1 || evs[0].Data == nil {
		t.Fatalf("ReachableChanged: %+v", evs)
	}
	var ev brbinfo.ReachableChangedEvent
	eventFields(t, evs[0].Data, &ev)
	if ev.ReachableNewValue {
		t.Error("ReachableNewValue true")
	}

	// Remove: PartsLists shrink; the number is not given again.
	if err := b.br.Remove("CLU212345678.DOU0001"); err != nil {
		t.Fatal(err)
	}
	b.wait(100 * time.Millisecond)
	got = attrReports(sub.take())
	if !slices.Equal(last(partsReports(t, got, 1)), u64(3, 4)) || !slices.Equal(last(partsReports(t, got, 0)), u64(1, 3, 4)) {
		t.Errorf("after Remove: root %v, Aggregator %v", partsReports(t, got, 0), partsReports(t, got, 1))
	}
	if ep := b.addPlug("CLU212345678.DOU0003", "Attic"); ep != 5 {
		t.Errorf("next device after a removal: %d, want 5", ep)
	}
}

// After a restart the declared devices are on their old endpoints and a controller
// reads them there (9.2.10 persistence across reboot).
func TestBridgeRestart(t *testing.T) {
	order := []string{"a", "b", "c"}
	b := newBridgeRig(t, func(b *bridgeRig) {
		for _, uid := range order {
			b.addPlug(uid, "Plug "+uid)
		}
	})
	before := map[string]uint16{}
	for _, uid := range order {
		before[uid], _ = b.br.Endpoint(uid)
	}
	b.devN.Close()
	_ = b.conn.Close()
	order = []string{"c", "a"} // b no longer declared, other order
	b.start()
	if gone, err := b.br.Prune(); err != nil || !slices.Equal(gone, []string{"b"}) {
		t.Fatalf("Prune: %v %v", gone, err)
	}
	b.connect()
	reps := b.read(b.cs, im.AttributePath{Cluster: dm.Some(brbinfo.ID), Attribute: dm.Some(uint32(brbinfo.AttributeNodeLabel))})
	got := labels(t, reps)
	if len(got) != 2 || got[before["a"]] != "Plug a" || got[before["c"]] != "Plug c" {
		t.Errorf("labels by endpoint after restart: %v (before %v)", got, before)
	}
	if ep := b.addPlug("d", "Plug d"); ep != 5 {
		t.Errorf("new device after restart: %d, want 5", ep)
	}
}

// A wildcard read of everything over 100 bridged devices: every report message within
// MaxPayload (chunked, 8.4), all 100 endpoints with their UniqueID; more than
// MaxReadPaths paths is PATHS_EXHAUSTED.
func TestBridgeWildcardReadHundred(t *testing.T) {
	b := newBridgeRig(t, func(b *bridgeRig) {
		for i := range 100 {
			b.addPlug(fmt.Sprintf("CLU212345678.DOU%04d", i), fmt.Sprintf("Plug %d", i))
		}
	})
	req, _ := im.ReadRequest{AttributeRequests: []im.AttributePath{{}}, FabricFiltered: true}.Encode()
	c := b.ctrl.Request(b.cs, im.OpReadRequest, req)
	b.w.Run(10 * time.Second)
	c.Close()
	b.w.Run(time.Millisecond)
	ids := map[uint16]bool{}
	chunks := 0
	for _, m := range c.Got {
		if m.Opcode != im.OpReportData {
			continue
		}
		chunks++
		if len(m.Payload) > im.MaxPayload {
			t.Errorf("report of %d bytes", len(m.Payload))
		}
	}
	for _, a := range attrReports(c.Reports()) {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == brbinfo.ID && a.Data.Path.Attribute.Or(0) == uint32(brbinfo.AttributeUniqueID) {
			ids[a.Data.Path.Endpoint.Or(0)] = true
		}
	}
	if len(ids) != 100 || chunks < 20 {
		t.Errorf("%d UniqueIDs in %d chunks", len(ids), chunks)
	}

	var paths []im.AttributePath
	for i := range im.MaxReadPaths + 1 {
		paths = append(paths, attr(uint16(2+i), oo.ID, uint32(oo.AttributeOnOff)))
	}
	req, _ = im.ReadRequest{AttributeRequests: paths, FabricFiltered: true}.Encode()
	c = b.ctrl.Request(b.cs, im.OpReadRequest, req)
	b.w.Run(time.Second)
	c.Close()
	if m := c.Last(); m.Opcode != im.OpStatusResponse {
		t.Errorf("%d paths: opcode %#x", len(paths), m.Opcode)
	} else if st, _ := im.DecodeStatusResponse(m.Payload); st.Status != im.PathsExhausted {
		t.Errorf("%d paths: %v", len(paths), st.Status)
	}
}

// A temperature reading from the application reaches a subscriber (9.12.4.2).
func TestBridgeSensorReport(t *testing.T) {
	b := newBridgeRig(t, func(b *bridgeRig) { b.addTemp("CLU212345678.TMP0001", "Hall") })
	sub := b.subscribe(0, 60, attr(2, tm.ID, uint32(tm.AttributeMeasuredValue)))
	b.wait(5 * time.Second)
	sub.take()
	b.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })
	if err := b.temps["CLU212345678.TMP0001"].Measurement.Report(2150); err != nil {
		t.Fatal(err)
	}
	b.wait(100 * time.Millisecond)
	got := attrReports(sub.take())
	if len(got) != 1 || value(t, got[0]).Int != 2150 {
		t.Errorf("reports %+v", got)
	}
}

func last(v [][]uint64) []uint64 {
	if len(v) == 0 {
		return nil
	}
	return v[len(v)-1]
}

// sameReport reports whether some ReportData holds both a match of a and of b.
func sameReport(reps []im.ReportData, a, b func(im.AttributeReport) bool) bool {
	return slices.ContainsFunc(reps, func(r im.ReportData) bool {
		return slices.ContainsFunc(r.AttributeReports, a) && slices.ContainsFunc(r.AttributeReports, b)
	})
}

// labels maps endpoint to the NodeLabel values reported.
func labels(t *testing.T, reps []im.AttributeReport) map[uint16]string {
	out := map[uint16]string{}
	for _, a := range reps {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == brbinfo.ID && a.Data.Path.Attribute.Or(0) == uint32(brbinfo.AttributeNodeLabel) {
			out[a.Data.Path.Endpoint.Or(0)] = value(t, a).Str
		}
	}
	return out
}

// cmdOn invokes a command without fields on endpoint e.
func (b *bridgeRig) cmdOn(e uint16, cluster, cmd uint32) im.Status {
	b.t.Helper()
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(e, cluster, cmd), Fields: encode(b.t, emptyFields{})}}}
	raw, _ := req.Encode()
	c := b.ctrl.Request(b.cs, im.OpInvokeRequest, raw)
	b.w.Net.Flush()
	m := c.Last()
	c.Close()
	b.w.Net.Flush()
	resp, err := im.DecodeInvokeResponse(m.Payload)
	if err != nil || len(resp.InvokeResponses) != 1 {
		b.t.Fatalf("%+v %v", resp, err)
	}
	if ib := resp.InvokeResponses[0]; ib.Status != nil {
		return ib.Status.Status.Status
	}
	return im.Success
}

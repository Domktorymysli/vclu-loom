package node_test

import (
	"testing"
	"time"

	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// collector gathers Report transactions, answers SUCCESS and closes the exchange,
// so a long run does not fill the controller's exchange pool.
type collector struct{ subscriber }

func (c *collector) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	c.subscriber.OnMessage(e, h, p)
	e.Close()
}

// subscribe opens a subscription (min, max seconds) on the light rig's CASE session
// and returns the collector of its reports.
func (l *lightRig) subscribe(min, max uint16, paths ...im.AttributePath) *collector {
	l.t.Helper()
	sub := &collector{subscriber{t: l.t}}
	l.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })
	req := im.SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: min, MaxIntervalCeiling: max, ReadRequest: im.ReadRequest{FabricFiltered: true, AttributeRequests: paths}}
	b, _ := req.Encode()
	c := l.ctrl.Request(l.cs, im.OpSubscribeRequest, b)
	l.w.Net.Flush()
	if c.Last().Opcode != im.OpSubscribeResponse {
		l.t.Fatalf("subscribe: opcode %#x", c.Last().Opcode)
	}
	return sub
}

// attrReports flattens the attribute reports of reports.
func attrReports(reps []im.ReportData) []im.AttributeReport {
	var out []im.AttributeReport
	for _, r := range reps {
		out = append(out, r.AttributeReports...)
	}
	return out
}

func value(t *testing.T, a im.AttributeReport) tlv.Value {
	t.Helper()
	if a.Data == nil {
		t.Fatalf("status %+v", a.Status)
	}
	v, err := tlv.Decode(a.Data.Data)
	if err != nil {
		t.Fatal(err)
	}
	return v[0]
}

func onOffValues(t *testing.T, reps []im.AttributeReport) []bool {
	var out []bool
	for _, a := range reps {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == oo.ID {
			out = append(out, value(t, a).Bool)
		}
	}
	return out
}

// A subscriber sees a Toggle, an application Report and a fade; the fade's steps are
// quiet, so CurrentLevel is reported about once a second and at its end (7.7.8; CHIP
// LevelControlCluster.cpp QuieterReportingAttribute, 1000 ms).
func TestLightSubscription(t *testing.T) {
	l := newLightRig(t)
	sub := l.subscribe(0, 60, attr(1, oo.ID, uint32(oo.AttributeOnOff)), attr(1, lc.ID, uint32(lc.AttributeCurrentLevel)))
	sub.take()

	l.ok("toggle", l.cmd(oo.ID, uint32(oo.CommandToggle), nil))
	l.wait(100 * time.Millisecond)
	got := attrReports(sub.take())
	// The On also fades the level (OO feature, OnOffTransitionTime 0), so CurrentLevel may come too.
	if on := onOffValues(t, got); len(on) != 1 || !on[0] {
		t.Fatalf("after toggle: %v", on)
	}

	if err := l.light.OnOff.Report(false); err != nil {
		t.Fatal(err)
	}
	l.wait(100 * time.Millisecond)
	got = attrReports(sub.take())
	if on := onOffValues(t, got); len(got) != 1 || len(on) != 1 || on[0] {
		t.Fatalf("after Report(false): %v (%d reports)", on, len(got))
	}

	l.ok("move", l.cmd(lc.ID, uint32(lc.CommandMoveToLevelWithOnOff), mtl(1, 100, 0, 0))) // 254 -> 1 in 10 s
	for range 120 {
		l.wait(100 * time.Millisecond)
	}
	var levels []uint64
	for _, a := range attrReports(sub.take()) {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == lc.ID {
			levels = append(levels, value(t, a).Uint)
		}
	}
	if len(levels) < 3 || len(levels) > 13 || levels[len(levels)-1] != 1 {
		t.Errorf("%d CurrentLevel reports for a 10 s fade: %v", len(levels), levels)
	}
}

// PartsList of endpoint 0 is reported when an endpoint is removed and added; a concrete
// subscription into the removed endpoint gets UNSUPPORTED_ENDPOINT, a wildcard one drops it.
func TestLightRemoveSubscriptions(t *testing.T) {
	l := newLightRig(t)
	parts := l.subscribe(0, 60, attr(0, desc.ID, uint32(desc.AttributePartsList)))
	parts.take()
	concrete := l.subscribe(0, 60, attr(1, oo.ID, uint32(oo.AttributeOnOff)))
	concrete.take()
	wild := l.subscribe(0, 60, im.AttributePath{Cluster: dm.Some(oo.ID), Attribute: dm.Some(uint32(oo.AttributeOnOff))})
	wild.take()
	// All three share the session's IM handler; route by subscription ID.
	all := &collector{subscriber{t: t}}
	l.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return all })

	if err := l.devN.Remove(1); err != nil {
		t.Fatal(err)
	}
	l.wait(2 * time.Second)
	reps := all.take()

	if len(reps) == 0 {
		t.Fatal("no report after Remove")
	}
	sawParts, sawStatus := false, false
	for _, r := range reps {
		for _, a := range r.AttributeReports {
			switch {
			case a.Data != nil && a.Data.Path.Cluster.Or(0) == desc.ID:
				sawParts = len(value(t, a).Children) == 0
			case a.Status != nil && a.Status.Path.Endpoint.Or(0) == 1:
				sawStatus = a.Status.Status.Status == im.UnsupportedEndpoint
			case a.Data != nil && a.Data.Path.Endpoint.Or(0) == 1:
				t.Errorf("data of the removed endpoint: %+v", a.Data.Path)
			}
		}
	}
	if !sawParts || !sawStatus {
		t.Errorf("PartsList [] %v, UNSUPPORTED_ENDPOINT %v: %+v", sawParts, sawStatus, reps)
	}

	again := devices.NewDimmableLight(l.devN.Env(1), devices.LightConfig{})
	if err := l.devN.Add(again.Endpoint); err != nil {
		t.Fatal(err)
	}
	l.wait(100 * time.Millisecond)
	sawParts, sawOnOff := false, false
	for _, a := range attrReports(all.take()) {
		if a.Data != nil && a.Data.Path.Cluster.Or(0) == desc.ID {
			v := value(t, a)
			sawParts = len(v.Children) == 1 && v.Children[0].Uint == 1
		}
		sawOnOff = sawOnOff || a.Data != nil && a.Data.Path.Endpoint.Or(0) == 1 && a.Data.Path.Cluster.Or(0) == oo.ID
	}
	if !sawParts {
		t.Error("PartsList [1] not reported after Add")
	}
	if !sawOnOff { // the wildcard and the concrete subscription cover the endpoint again
		t.Error("OnOff of the added endpoint not reported")
	}
}

// With only a PartsList subscription, Remove and Add are reported through the change hook.
func TestLightPartsListReported(t *testing.T) {
	l := newLightRig(t)
	parts := l.subscribe(0, 60, attr(0, desc.ID, uint32(desc.AttributePartsList)))
	l.wait(5 * time.Second) // the subscription's own exchanges settle
	parts.take()
	lens := func() []int {
		var out []int
		for _, a := range attrReports(parts.take()) {
			out = append(out, len(value(t, a).Children))
		}
		return out
	}
	if err := l.devN.Remove(1); err != nil {
		t.Fatal(err)
	}
	l.wait(100 * time.Millisecond)
	if got := lens(); len(got) != 1 || got[0] != 0 {
		t.Errorf("after Remove: %v", got)
	}
	if err := l.devN.Add(devices.NewDimmableLight(l.devN.Env(1), devices.LightConfig{}).Endpoint); err != nil {
		t.Fatal(err)
	}
	l.wait(100 * time.Millisecond)
	if got := lens(); len(got) != 1 || got[0] != 1 {
		t.Errorf("after Add: %v", got)
	}
}

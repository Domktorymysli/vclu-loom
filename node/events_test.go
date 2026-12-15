package node_test

import (
	"testing"
	"time"

	ac "github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// subscriber collects the device's Report transactions and answers SUCCESS.
type subscriber struct {
	t       *testing.T
	reports []im.ReportData
}

func (s *subscriber) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if h.Opcode != im.OpReportData {
		return
	}
	r, err := im.DecodeReportData(p)
	if err != nil {
		s.t.Errorf("report: %v", err)
		return
	}
	s.reports = append(s.reports, r)
	if !r.SuppressResponse {
		b, _ := im.StatusResponse{Status: im.Success}.Encode()
		_ = e.Send(message.ProtocolInteractionModel, im.OpStatusResponse, b, 0)
	}
}

func (s *subscriber) OnDeliveryFailed(*exchange.Exchange, error) {}

func (s *subscriber) take() []im.ReportData {
	out := s.reports
	s.reports = nil
	return out
}

// commissioned runs commissioning to CommissioningComplete and returns the CASE session.
func (r *rig) commissioned() *session.Secure {
	r.t.Helper()
	r.commission()
	cs, err := r.caseSession()
	if err != nil {
		r.t.Fatal(err)
	}
	var done gc.CommissioningCompleteResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if done.ErrorCode != gc.CommissioningErrorOK {
		r.t.Fatal(done.ErrorCode)
	}
	return cs
}

// readEvents reads event paths on s.
func (r *rig) readEvents(s *session.Secure, paths ...im.EventPath) []im.EventReport {
	r.t.Helper()
	b, _ := im.ReadRequest{EventRequests: paths, FabricFiltered: true}.Encode()
	c := r.ctrl.Request(s, im.OpReadRequest, b)
	r.w.Run(time.Second)
	c.Close()
	r.w.Run(time.Millisecond)
	var out []im.EventReport
	for _, rep := range c.Reports() {
		out = append(out, rep.EventReports...)
	}
	return out
}

func evPath(c, e uint32) im.EventPath {
	return im.EventPath{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(c), Event: dm.Some(e)}
}

func eventFields(t *testing.T, d *im.EventData, v interface{ DecodeTLV(*tlv.Reader) error }) {
	t.Helper()
	rd := tlv.NewReader(d.Data)
	_ = rd.Next()
	if err := v.DecodeTLV(rd); err != nil {
		t.Fatal(err)
	}
}

// 11.1.6.1 StartUp after boot, 7.14.1.1 numbers across a restart, 11.1.6.2 ShutDown sent to
// subscribers on Close, 8.5 a NodeLabel write from another session reported to a subscriber
// (chip-tool basicinformation subscribe node-label 1 10), 9.10.9.1 AccessControlEntryChanged
// for the writer's fabric, 11.1.6.3 Leave on RemoveFabric, and subscriptions ending with their fabric.
func TestSpecNodeEventsAndSubscriptions(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	sub := &subscriber{t: t}
	r.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })

	evs := r.readEvents(cs, evPath(bi.ID, uint32(bi.EventStartUp)))
	if len(evs) != 1 || evs[0].Data == nil || evs[0].Data.Priority != uint8(im.PriorityCritical) {
		t.Fatalf("StartUp: %+v", evs)
	}
	var up bi.StartUpEvent
	eventFields(t, evs[0].Data, &up)
	if up.SoftwareVersion != info().SoftwareVersion {
		t.Fatalf("StartUp %+v", up)
	}
	first := evs[0].Data.EventNumber

	// Subscribe to NodeLabel (min 1, max 10) and to the Basic Information events.
	req := im.SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{FabricFiltered: true,
		AttributeRequests: []im.AttributePath{attr(0, bi.ID, uint32(bi.AttributeNodeLabel))},
		EventRequests:     []im.EventPath{{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(bi.ID), IsUrgent: dm.Some(true)}}}}
	b, _ := req.Encode()
	c := r.ctrl.Request(cs, im.OpSubscribeRequest, b)
	r.w.Run(time.Millisecond)
	if c.Last().Opcode != im.OpSubscribeResponse {
		t.Fatalf("subscribe: opcode %#x", c.Last().Opcode)
	}
	if prime := c.Reports(); len(prime) != 1 || len(prime[0].AttributeReports) != 1 || len(prime[0].EventReports) != 1 {
		t.Fatalf("priming %+v", prime)
	}
	// A second controller session writes NodeLabel.
	cs2, err := r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	w := tlv.NewWriter()
	w.String(tlv.Anonymous(), "kitchen")
	label, _ := w.Bytes()
	wb, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(0, bi.ID, uint32(bi.AttributeNodeLabel)), Data: label}}}.Encode()
	wc := r.ctrl.Request(cs2, im.OpWriteRequest, wb)
	r.w.Run(2 * time.Second)
	wc.Close()
	got := sub.take()
	if len(got) != 1 || len(got[0].AttributeReports) != 1 || stringValue(t, got[0].AttributeReports[0]) != "kitchen" {
		t.Fatalf("report after the write: %+v", got)
	}
	// Liveness at the max interval.
	r.w.Run(11 * time.Second)
	if got := sub.take(); len(got) == 0 || len(got[len(got)-1].AttributeReports) != 0 {
		t.Fatalf("liveness: %+v", got)
	}

	// AddNOC's admin entry was an Added event by passcode 0 (CHIP; TC_ACL_2_6 step 3, TC_ACL_2_8);
	// an ACL write by the admin: one Changed event for its one entry, visible to its fabric.
	acl := r.read(cs, attr(0, ac.ID, uint32(ac.AttributeACL)))
	ab, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(0, ac.ID, uint32(ac.AttributeACL)), Data: acl[0].Data.Data}}}.Encode()
	wc = r.ctrl.Request(cs, im.OpWriteRequest, ab)
	r.w.Run(time.Second)
	wc.Close()
	evs = r.readEvents(cs, im.EventPath{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(ac.ID)})
	if len(evs) != 2 || evs[0].Data == nil || evs[1].Data == nil {
		t.Fatalf("AccessControlEntryChanged: %+v", evs)
	}
	var added ac.AccessControlEntryChangedEvent
	eventFields(t, evs[0].Data, &added)
	if p, _ := added.AdminPasscodeID.Get(); added.ChangeType != ac.ChangeTypeAdded || !added.AdminNodeID.IsNull() || p != 0 ||
		added.FabricIndex != 1 || added.LatestValue.IsNull() {
		t.Fatalf("AddNOC event %+v", added)
	}
	var ch ac.AccessControlEntryChangedEvent
	eventFields(t, evs[1].Data, &ch)
	if id, _ := ch.AdminNodeID.Get(); ch.ChangeType != ac.ChangeTypeChanged || id != adminNode || ch.FabricIndex != 1 || !ch.AdminPasscodeID.IsNull() {
		t.Fatalf("event %+v", ch)
	}

	// Close: ShutDown reaches the urgent subscriber at once.
	sub.take()
	r.devN.Close()
	r.w.Run(time.Millisecond)
	shut := false
	for _, rep := range sub.take() {
		for _, e := range rep.EventReports {
			shut = shut || e.Data != nil && e.Data.Path.Event.Or(99) == uint32(bi.EventShutDown)
		}
	}
	if !shut {
		t.Fatal("no ShutDown event at Close")
	}
	_ = r.conn.Close()
	r.start()
	cs, err = r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	evs = r.readEvents(cs, evPath(bi.ID, uint32(bi.EventStartUp)))
	if len(evs) != 1 || evs[0].Data.EventNumber <= first {
		t.Fatalf("StartUp after restart: %+v (before %d)", evs, first)
	}

	// Another ACL write, so the fabric has an event when it is removed.
	acl = r.read(cs, attr(0, ac.ID, uint32(ac.AttributeACL)))
	ab, _ = im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(0, ac.ID, uint32(ac.AttributeACL)), Data: acl[0].Data.Data}}}.Encode()
	wc = r.ctrl.Request(cs, im.OpWriteRequest, ab)
	r.w.Run(time.Second)
	wc.Close()
	if n := len(r.devN.Events().Since(0, func(e *im.EventRecord) bool { return e.Fabric == 1 })); n != 1 {
		t.Fatalf("%d events of fabric 1 before RemoveFabric", n)
	}

	// RemoveFabric: Leave recorded, the fabric's subscription ended.
	b, _ = req.Encode()
	c = r.ctrl.Request(cs, im.OpSubscribeRequest, b)
	r.w.Run(time.Millisecond)
	if c.Last().Opcode != im.OpSubscribeResponse {
		t.Fatal("no subscription after restart")
	}
	var nr oc.NOCResponse
	r.response(r.invoke(cs, oc.ID, uint32(oc.CommandRemoveFabric), &oc.RemoveFabricRequest{FabricIndex: 1}, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusOK {
		t.Fatal(nr.StatusCode)
	}
	leave := r.devN.Events().Since(0, func(e *im.EventRecord) bool { return e.Path.Event == uint32(bi.EventLeave) })
	if len(leave) != 1 {
		t.Fatalf("%d Leave events", len(leave))
	}
	// The removed fabric's fabric-sensitive events are gone; the next commissioner may get index 1.
	if n := len(r.devN.Events().Since(0, func(e *im.EventRecord) bool { return e.Fabric == 1 })); n != 0 {
		t.Fatalf("%d events of the removed fabric kept", n)
	}
	sub.take()
	r.w.Run(30 * time.Second)
	if got := sub.take(); len(got) != 0 {
		t.Fatalf("%d reports after RemoveFabric", len(got))
	}
}

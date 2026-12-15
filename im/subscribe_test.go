package im_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Ports of the subscription cases of connectedhomeip src/app/tests/TestReadInteraction.cpp
// at 3e201930 (lines cited per case), on a device with a PASE session to a subscriber over
// the in-memory network. CHIP drives a ReadClient; here the subscriber is raw messages.

// Constants of TestReadInteraction.cpp:66-76.
const (
	kTestClusterID       = 6
	kTestEndpointID      = 1
	kTestDataVersion1    = 3
	kInvalidTestCluster  = 7
	kTestEventEndpointID = kMockEndpoint1
)

var (
	kTestEventClusterID  = mockClusterID(1)
	kTestEventIDDebug    = mockEventID(1)
	kTestEventIDCritical = mockEventID(2)
)

type subWorld struct {
	*imWorld
	events  *im.EventStore
	cluster *mockCluster // endpoint 1, cluster 6
	got     []im.ReportData
	answer  func(r im.ReportData) (op uint8, payload []byte, send bool)
	deny    func(p access.RequestPath) bool // revokes access after the fact (an ACL change)
}

// newSubWorld is CHIP's test node: endpoint 1 cluster 6 with attributes 1-4 at data version 3
// (TestImCustomDataModel, SetVersionTo :558), the mock endpoints of attribute-storage.cpp,
// and MockEventId(1) and (2) on kMockEndpoint1 MockClusterId(1).
func newSubWorld(t *testing.T) *subWorld {
	w := stacktest.New(t)
	x := &subWorld{imWorld: &imWorld{w: w, ctrl: w.Node("fe80::c"), dev: w.Node("fe80::d")}}
	m := chipMockModel()
	x.cluster = m.add(kTestEndpointID, &mockCluster{info: im.ClusterInfo{ID: kTestClusterID, Attributes: attrs()}, version: kTestDataVersion1})
	for _, a := range []uint32{1, 2, 3, 4} {
		x.cluster.info.Attributes = append(x.cluster.info.Attributes, im.AttributeInfo{ID: a, Read: access.View, Write: access.Operate})
	}
	ev := m.clusters[kMockEndpoint1][0].(*mockCluster)
	ev.info.Events = []im.EventInfo{{ID: kTestEventIDDebug}, {ID: kTestEventIDCritical}}
	x.model = m
	var err error
	x.events, err = im.NewEventStore(im.EventStoreConfig{Clock: w.Clock})
	if err != nil {
		t.Fatal(err)
	}
	x.server = im.NewServer(im.Config{Exchanges: x.dev.Ex, Clock: w.Clock, Model: m, Events: x.events,
		Access: func(sd access.SubjectDescriptor, p access.RequestPath, want access.Privilege) bool {
			return (x.deny == nil || !x.deny(p)) && access.Check(nil, sd, p, want, nil)
		}})
	if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
		Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
		t.Fatal(err)
	}
	if x.sess, err = w.Pair(x.ctrl, x.dev, stacktest.Passcode); err != nil {
		t.Fatal(err)
	}
	// The subscriber accepts the publisher's Report transactions and answers SUCCESS (8.6.1).
	x.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return x })
	return x
}

func (x *subWorld) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if h.Opcode != im.OpReportData {
		return
	}
	r, err := im.DecodeReportData(p)
	if err != nil {
		x.w.T.Errorf("report: %v", err)
		return
	}
	x.got = append(x.got, r)
	if r.SuppressResponse {
		return
	}
	op, b, send := im.OpStatusResponse, mustEncode(x.w.T.(*testing.T), im.StatusResponse{Status: im.Success}), true
	if x.answer != nil {
		op, b, send = x.answer(r)
	}
	if send {
		_ = e.Send(message.ProtocolInteractionModel, op, b, 0)
	}
}

func (x *subWorld) OnDeliveryFailed(*exchange.Exchange, error) {}

// generateEvents is GenerateEvents (:164): an Info event and a Critical event.
func (x *subWorld) generateEvents(t *testing.T) {
	t.Helper()
	for _, e := range []struct {
		id uint32
		p  im.Priority
	}{{kTestEventIDDebug, im.PriorityInfo}, {kTestEventIDCritical, im.PriorityCritical}} {
		if _, err := x.events.Log(im.ConcreteEventPath{Endpoint: kTestEventEndpointID, Cluster: kTestEventClusterID, Event: e.id},
			e.p, 0, &livenessEvent{}); err != nil {
			t.Fatal(err)
		}
	}
}

// advance moves the fake clock by exactly d, delivering everything due on the way.
func (x *subWorld) advance(d time.Duration) {
	end := x.w.Clock.Now().Add(d)
	x.w.Run(d)
	x.w.Clock.Set(end)
	x.w.Run(0)
}

// subscribe runs a Subscribe transaction and returns the priming reports and the response.
func (x *subWorld) subscribe(t *testing.T, req im.SubscribeRequest) ([]im.ReportData, *im.SubscribeResponse, im.Status) {
	t.Helper()
	req.FabricFiltered = true
	c := x.ctrl.Request(x.sess, im.OpSubscribeRequest, mustEncode(t, req))
	x.w.Run(time.Millisecond)
	if len(c.Got) == 0 {
		t.Fatal("no answer to the SubscribeRequest")
	}
	last := c.Last()
	switch last.Opcode {
	case im.OpStatusResponse:
		return c.Reports(), nil, lastStatus(t, c)
	case im.OpSubscribeResponse:
		r, err := im.DecodeSubscribeResponse(last.Payload)
		if err != nil {
			t.Fatal(err)
		}
		return c.Reports(), &r, im.Success
	}
	t.Fatalf("answer opcode %#x", last.Opcode)
	return nil, nil, 0
}

func countAttrs(rs []im.ReportData) (data, statuses int) {
	for _, r := range rs {
		for _, a := range r.AttributeReports {
			if a.Data != nil {
				data++
			} else {
				statuses++
			}
		}
	}
	return
}

func countEvents(rs []im.ReportData) (n int) {
	for _, r := range rs {
		n += len(r.EventReports)
	}
	return
}

func eventPath(ep uint16, cl, ev uint32) im.EventPath {
	return im.EventPath{Endpoint: dm.Some(ep), Cluster: dm.Some(cl), Event: dm.Some(ev)}
}

// roundtripRequest is the request of TestSubscribeRoundtrip (:2739-2765).
func roundtripRequest(min, max uint16, keep bool) im.SubscribeRequest {
	return im.SubscribeRequest{KeepSubscriptions: keep, MinIntervalFloor: min, MaxIntervalCeiling: max,
		ReadRequest: im.ReadRequest{
			EventRequests: []im.EventPath{eventPath(kTestEventEndpointID, kTestEventClusterID, kTestEventIDDebug),
				eventPath(kTestEventEndpointID, kTestEventClusterID, kTestEventIDCritical)},
			AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 1), ap(kTestEndpointID, kTestClusterID, 2)},
		}}
}

// TestSubscribeRoundtrip (:2723)
func TestCHIPSubscribeRoundtrip(t *testing.T) {
	x := newSubWorld(t)
	if _, resp, st := x.subscribe(t, roundtripRequest(1, 2, true)); resp == nil {
		t.Fatalf("first subscription: %v", st)
	}
	// :2787 a second one with KeepSubscriptions false replaces the first.
	prime, resp, _ := x.subscribe(t, roundtripRequest(1, 2, false))
	if resp == nil || x.server.Subscriptions() != 1 {
		t.Fatalf("%d subscriptions", x.server.Subscriptions())
	}
	if d, _ := countAttrs(prime); d != 2 {
		t.Fatalf("priming: %d attributes", d)
	}
	if prime[0].SubscriptionID.Or(0) != resp.SubscriptionID || resp.MaxInterval != 2 {
		t.Fatalf("subscription %d, response %+v", prime[0].SubscriptionID.Or(0), resp)
	}
	x.generateEvents(t)
	dirty := func(ps ...im.AttributePath) {
		x.advance(time.Second) // :2834 the min interval elapses
		x.got = nil
		for _, p := range ps {
			x.server.MarkDirty(p)
		}
		x.w.Run(time.Millisecond)
	}
	// :2840 two paths: one report with both and the events.
	dirty(ap(kTestEndpointID, kTestClusterID, 1), ap(kTestEndpointID, kTestClusterID, 2))
	if d, _ := countAttrs(x.got); len(x.got) != 1 || d != 2 || countEvents(x.got) != 2 {
		t.Fatalf("2 paths: %d reports, %d attributes, %d events", len(x.got), d, countEvents(x.got))
	}
	// :2855 two paths and one again; :2870 with an overlapping list item; :2885 with an unsubscribed attribute.
	li := ap(kTestEndpointID, kTestClusterID, 2)
	li.ListIndex = dm.Some(dm.NonNull[uint16](1))
	for _, third := range []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 2), li, ap(kTestEndpointID, kTestClusterID, 3)} {
		dirty(ap(kTestEndpointID, kTestClusterID, 1), ap(kTestEndpointID, kTestClusterID, 2), third)
		if d, _ := countAttrs(x.got); len(x.got) != 1 || d != 2 || countEvents(x.got) != 0 {
			t.Fatalf("third %+v: %d reports, %d attributes, %d events", third, len(x.got), d, countEvents(x.got))
		}
	}
	// :2906 nothing changes until the max interval: an empty report keeps the subscription alive.
	x.got = nil
	x.advance(2 * time.Second)
	if d, _ := countAttrs(x.got); len(x.got) != 1 || d != 0 || x.got[0].SuppressResponse {
		t.Fatalf("liveness: %d reports, %d attributes", len(x.got), d)
	}
}

// TestProcessSubscribeRequest (:2296) and TestReadHandlerSetMaxReportingInterval (:886), the
// non-ICD branch: the max interval is the subscriber's ceiling and stays within
// max(3600, ceiling) (8.5.3.2, SUBSCRIPTION_MAX_INTERVAL_PUBLISHER_LIMIT of a non-ICD). The CHIP request carries ListIndex 5,
// which CHIP accepts here and refuses later; we refuse list indexes in reads (8.9.2.1), so the path has none.
func TestCHIPSubscribeIntervals(t *testing.T) {
	x := newSubWorld(t)
	for _, c := range []struct{ min, max, want uint16 }{{2, 3, 3}, {120, 500, 500}, {0, 7200, 7200}, {0, 0, 1}} {
		req := im.SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: c.min, MaxIntervalCeiling: c.max,
			ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 4)}}}
		_, resp, st := x.subscribe(t, req)
		if resp == nil || resp.MaxInterval != c.want {
			t.Fatalf("%+v: %v %+v", c, st, resp)
		}
		min, max, _ := x.server.SubscriptionIntervals(resp.SubscriptionID)
		if min != c.min || max != c.want || max < min || max > max16(3600, c.max) {
			t.Fatalf("%+v: intervals %d %d", c, min, max)
		}
	}
}

func max16(a, b uint16) uint16 { return max(a, b) }

// Subscribe Request processing (8.4.3.2 steps 1, 4, 7; 8.2.5.3): statuses instead of a subscription.
func TestSpecSubscribeRefused(t *testing.T) {
	x := newSubWorld(t)
	attr := []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 1)}
	for name, c := range map[string]struct {
		req  im.SubscribeRequest
		want im.Status
	}{
		// TestSubscribeInvalidInterval (:4148): CHIP's client refuses to send it; the publisher refuses it (step 7.b).
		"min above max": {im.SubscribeRequest{MinIntervalFloor: 6, MaxIntervalCeiling: 5, ReadRequest: im.ReadRequest{AttributeRequests: attr}}, im.InvalidAction},
		// TestSubscribeInvalidAttributePathRoundtrip (:4041): CHIP establishes the subscription and primes
		// it with a status. Spec 1.6.1 8.4.3.2 step 7.a: no error-free path left, INVALID_ACTION.
		"only an invalid path": {im.SubscribeRequest{MaxIntervalCeiling: 1,
			ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kInvalidTestCluster, 1)}}}, im.InvalidAction},
		"no paths":            {im.SubscribeRequest{MaxIntervalCeiling: 1}, im.InvalidAction},
		"wildcard to nothing": {im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{{Cluster: dm.Some[uint32](0x1234)}}}}, im.InvalidAction},
		"event wildcard to nothing": {im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{
			EventRequests: []im.EventPath{{Endpoint: dm.Some[uint16](kTestEndpointID)}}}}, im.InvalidAction},
		"list index": {im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{
			{Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](6), Attribute: dm.Some[uint32](1), ListIndex: dm.Some(dm.NonNull[uint16](5))}}}}, im.InvalidAction},
		"event without cluster": {im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{
			EventRequests: []im.EventPath{{Event: dm.Some[uint32](1)}}}}, im.InvalidAction},
		"33 paths": {im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{AttributeRequests: make([]im.AttributePath, 33)}}, im.PathsExhausted},
	} {
		if _, resp, st := x.subscribe(t, c.req); resp != nil || st != c.want {
			t.Errorf("%s: %v %+v", name, st, resp)
		}
		x.w.Run(time.Second) // acknowledgements close the exchanges (8 per session)
	}
	if x.server.Subscriptions() != 0 {
		t.Fatalf("%d subscriptions left", x.server.Subscriptions())
	}
	// TestReadHandlerMalformedSubscribeRequest (:5580) and TestReadHandlerInvalidSubscribeRequest (:5864):
	// an empty or unterminated SubscribeRequest gets INVALID_ACTION.
	for _, b := range [][]byte{{}, {0x15}, {0x15, 0x18}} {
		c := x.ctrl.Request(x.sess, im.OpSubscribeRequest, b)
		x.w.Run(time.Millisecond)
		if len(c.Got) == 0 {
			t.Errorf("% x: no answer", b)
		} else if st := lastStatus(t, c); st != im.InvalidAction {
			t.Errorf("% x: %v", b, st)
		}
	}
}

// TestSubscribeEarlyReport (:3081) and TestSubscribeUrgentWildcardEvent (:3288): an urgent
// event path makes a report at the min interval; a non-urgent one waits for the max interval (8.5).
func TestCHIPSubscribeUrgentEvents(t *testing.T) {
	x := newSubWorld(t)
	paths := func(urgent bool) []im.EventPath {
		p := im.EventPath{Endpoint: dm.Some[uint16](kTestEventEndpointID), Cluster: dm.Some(kTestEventClusterID)}
		if urgent {
			p.IsUrgent = dm.Some(true)
		}
		return []im.EventPath{p, eventPath(kTestEventEndpointID, kTestEventClusterID, kTestEventIDCritical)}
	}
	ids := map[uint32]string{}
	for _, urgent := range []bool{false, true} {
		_, resp, st := x.subscribe(t, im.SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: 1, MaxIntervalCeiling: 3600,
			ReadRequest: im.ReadRequest{EventRequests: paths(urgent)}})
		if resp == nil {
			t.Fatal(st)
		}
		ids[resp.SubscriptionID] = map[bool]string{false: "non-urgent", true: "urgent"}[urgent]
	}
	x.got = nil
	x.generateEvents(t)
	x.advance(600 * time.Millisecond) // :3368 before the min interval: nothing
	if len(x.got) != 0 {
		t.Fatalf("%d reports before the min interval", len(x.got))
	}
	x.advance(800 * time.Millisecond) // :3376 past it: the urgent subscription reports
	if len(x.got) != 1 || ids[x.got[0].SubscriptionID.Or(0)] != "urgent" || countEvents(x.got) != 2 {
		t.Fatalf("after the min interval: %+v", x.got)
	}
	x.got = nil
	x.advance(2100 * time.Millisecond) // :3407 nothing more
	if len(x.got) != 0 {
		t.Fatalf("%d reports later", len(x.got))
	}
	x.advance(3600 * time.Second) // the max interval: both report, the non-urgent one with the events
	n := map[string]int{}
	for _, r := range x.got {
		n[ids[r.SubscriptionID.Or(0)]] += len(r.EventReports)
	}
	if n["non-urgent"] != 2 || n["urgent"] != 0 {
		t.Fatalf("at the max interval: %v", n)
	}
}

// TestSubscribeWildcardEndpointEvent (:3244): an event path with a wildcard endpoint primes
// with the matching event and no failure status.
func TestCHIPSubscribeWildcardEndpointEvent(t *testing.T) {
	x := newSubWorld(t)
	x.generateEvents(t)
	prime, resp, st := x.subscribe(t, im.SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{
		EventRequests: []im.EventPath{{Cluster: dm.Some(kTestEventClusterID), Event: dm.Some(kTestEventIDCritical)}}}})
	if resp == nil {
		t.Fatal(st)
	}
	d, _ := countAttrs(prime)
	if countEvents(prime) != 1 || d != 0 || prime[0].EventReports[0].Data == nil {
		t.Fatalf("priming: %+v", prime)
	}
}

// TestSubscribePartialOverlap (:3847) and TestSubscribeSetDirtyFullyOverlap (:3919): a dirty
// path wider than or crossing the subscribed one reports exactly the subscribed attribute.
func TestCHIPSubscribeOverlap(t *testing.T) {
	for name, c := range map[string]struct{ sub, dirty im.AttributePath }{
		"partial": {im.AttributePath{Cluster: dm.Some(mockClusterID(3)), Attribute: dm.Some(mockAttributeID(1))},
			im.AttributePath{Endpoint: dm.Some[uint16](kMockEndpoint2), Cluster: dm.Some(mockClusterID(3))}},
		"full": {ap(kMockEndpoint2, mockClusterID(3), mockAttributeID(1)), im.AttributePath{}},
	} {
		x := newSubWorld(t)
		prime, resp, st := x.subscribe(t, im.SubscribeRequest{MaxIntervalCeiling: 1, ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{c.sub}}})
		if d, _ := countAttrs(prime); resp == nil || d != 1 {
			t.Fatalf("%s: %v, %d attributes", name, st, d)
		}
		x.got = nil
		x.server.MarkDirty(c.dirty)
		x.w.Run(time.Millisecond)
		if d, _ := countAttrs(x.got); d != 1 {
			t.Fatalf("%s: %d attributes", name, d)
		}
		p := x.got[0].AttributeReports[0].Data.Path
		if p.Endpoint.Or(0) != kMockEndpoint2 || p.Cluster.Or(0) != mockClusterID(3) || p.Attribute.Or(0) != mockAttributeID(1) {
			t.Fatalf("%s: %+v", name, p)
		}
	}
}

// TestPostSubscribeRoundtripStatusReportTimeout (:4194): a report the subscriber never
// answers ends the subscription (8.5: the publisher MAY terminate); so does a session that is gone.
// TestSubscribeRoundtripStatusReportTimeout (:4313): no answer to the priming report, no subscription.
func TestCHIPSubscribeStatusReportTimeout(t *testing.T) {
	x := newSubWorld(t)
	_, resp, _ := x.subscribe(t, roundtripRequest(0, 1, false))
	if resp == nil {
		t.Fatal("no subscription")
	}
	x.answer = func(im.ReportData) (uint8, []byte, bool) { return 0, nil, false }
	x.server.MarkDirty(ap(kTestEndpointID, kTestClusterID, 1))
	x.advance(time.Minute)
	if x.server.Subscriptions() != 0 {
		t.Fatal("subscription kept without StatusResponse")
	}

	x = newSubWorld(t)
	c := x.ctrl.Request(x.sess, im.OpSubscribeRequest, mustEncode(t, roundtripRequest(2, 5, false)))
	c.Hold = true
	x.w.Run(time.Millisecond)
	if x.server.Subscriptions() != 1 {
		t.Fatal("no pending subscription")
	}
	x.advance(time.Minute)
	if x.server.Subscriptions() != 0 || len(c.Got) != 1 {
		t.Fatalf("%d subscriptions, %d messages", x.server.Subscriptions(), len(c.Got))
	}
}

// TestSubscribeSendUnknownMessage (:5715) and TestSubscribeSendInvalidStatusReport (:5791): a
// message other than a StatusResponse, or a malformed one, to a report gets INVALID_ACTION and ends
// the subscription; a StatusResponse other than SUCCESS ends it too (8.5).
func TestCHIPSubscribeBadAnswers(t *testing.T) {
	for name, answer := range map[string]func() (uint8, []byte){
		"unknown message": func() (uint8, []byte) { return im.OpWriteRequest, []byte{0x15, 0x18} },
		"malformed":       func() (uint8, []byte) { return im.OpStatusResponse, []byte{0x15} },
		"failure": func() (uint8, []byte) {
			b, _ := im.StatusResponse{Status: im.Failure}.Encode()
			return im.OpStatusResponse, b
		},
		"invalid subscription": func() (uint8, []byte) {
			b, _ := im.StatusResponse{Status: im.InvalidSubscription}.Encode()
			return im.OpStatusResponse, b
		},
	} {
		x := newSubWorld(t)
		if _, resp, _ := x.subscribe(t, roundtripRequest(0, 1, false)); resp == nil {
			t.Fatal("no subscription")
		}
		x.answer = func(im.ReportData) (uint8, []byte, bool) { op, b := answer(); return op, b, true }
		x.advance(time.Second)
		if x.server.Subscriptions() != 0 {
			t.Errorf("%s: subscription kept", name)
		}
	}
}

// TestSubscribeInvalidateFabric (:5908): removing the fabric ends its subscriptions;
// TestSubscriptionReportWithDefunctSession (:6022): so does closing the session.
func TestCHIPSubscribeFabricAndSession(t *testing.T) {
	x := newSubWorld(t)
	if _, resp, _ := x.subscribe(t, roundtripRequest(0, 0, true)); resp == nil {
		t.Fatal("no subscription")
	}
	x.server.FabricRemoved(x.sess.FabricIndex()) // PASE before AddNOC: fabric 0
	if x.server.Subscriptions() != 0 {
		t.Fatal("subscription kept after fabric removal")
	}
	if _, resp, _ := x.subscribe(t, roundtripRequest(0, 0, true)); resp == nil {
		t.Fatal("no subscription")
	}
	x.server.SessionClosed(x.dev.SM.Find(x.sess.PeerSessionID()))
	if x.server.Subscriptions() != 0 {
		t.Fatal("subscription kept after session close")
	}
	x.got = nil
	x.advance(10 * time.Second)
	if len(x.got) != 0 {
		t.Fatalf("%d reports after termination", len(x.got))
	}
}

// 8.5.3.4 and 8.4.3.2 step 3.a: DataVersionFilters only prime; later reports carry the changed cluster's version.
func TestSpecSubscribeDataVersionFilter(t *testing.T) {
	x := newSubWorld(t)
	req := im.SubscribeRequest{MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{
		AttributeRequests:  []im.AttributePath{{Endpoint: dm.Some[uint16](kTestEndpointID), Cluster: dm.Some[uint32](kTestClusterID)}},
		DataVersionFilters: []im.DataVersionFilter{{Path: im.ClusterPath{Endpoint: dm.Some[uint16](kTestEndpointID), Cluster: dm.Some[uint32](kTestClusterID)}, DataVersion: kTestDataVersion1}},
	}}
	prime, resp, st := x.subscribe(t, req)
	if d, _ := countAttrs(prime); resp == nil || d != 0 {
		t.Fatalf("priming with a matching filter: %v, %d attributes", st, d)
	}
	// A write bumps the version: the server sees it after the request (7.10.3) and reports the cluster.
	x.got = nil
	c := x.ctrl.Request(x.sess, im.OpWriteRequest, mustEncode(t, wreq(wdata(ap(kTestEndpointID, kTestClusterID, 2), 9))))
	x.w.Run(time.Millisecond)
	_ = c
	d, _ := countAttrs(x.got)
	if d == 0 || x.got[0].AttributeReports[0].Data.DataVersion.Or(0) != kTestDataVersion1+1 {
		t.Fatalf("after a write: %d attributes %+v", d, x.got)
	}
	// A version moved outside a request is seen by CheckVersions.
	x.got = nil
	x.cluster.version++
	x.server.CheckVersions()
	x.w.Run(time.Millisecond)
	if len(x.got) != 1 {
		t.Fatalf("%d reports after a version change", len(x.got))
	}
}

// A subscription is kept by its subscriber's fabric and node; the table is bounded and gives
// each fabric its 3 (2.11.2.2); a full table takes the oldest of a fabric above its share.
func TestSpecSubscriptionLimits(t *testing.T) {
	w := stacktest.New(t)
	x := &subWorld{imWorld: &imWorld{w: w, ctrl: w.Node("fe80::c"), dev: w.Node("fe80::d")}}
	m := chipMockModel()
	x.model = m
	x.server = im.NewServer(im.Config{Exchanges: x.dev.Ex, Clock: w.Clock, Model: m, MaxSubscriptions: 4})
	x.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return x })
	var sessions []*session.Secure
	for range 2 {
		if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
			Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
			t.Fatal(err)
		}
		s, err := w.Pair(x.ctrl, x.dev, stacktest.Passcode)
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, s)
	}
	req := im.SubscribeRequest{KeepSubscriptions: true, MaxIntervalCeiling: 60,
		ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{{}}, FabricFiltered: true}}
	ids := map[*session.Secure][]uint32{}
	sub := func(s *session.Secure) im.Status {
		c := x.ctrl.Request(s, im.OpSubscribeRequest, mustEncode(t, req))
		x.w.Run(time.Millisecond)
		if c.Last().Opcode == im.OpSubscribeResponse {
			r, _ := im.DecodeSubscribeResponse(c.Last().Payload)
			ids[s] = append(ids[s], r.SubscriptionID)
			return im.Success
		}
		return lastStatus(t, c)
	}
	// All PASE sessions have fabric 0; each PASE session is its own subscriber.
	for range 4 {
		if st := sub(sessions[0]); st != im.Success {
			t.Fatal(st)
		}
	}
	// Full: the fabric holds 4 > 3, its oldest goes.
	if st := sub(sessions[1]); st != im.Success || x.server.Subscriptions() != 4 {
		t.Fatalf("%v, %d subscriptions", st, x.server.Subscriptions())
	}
	if _, _, ok := x.server.SubscriptionIntervals(ids[sessions[0]][0]); ok {
		t.Fatal("the oldest subscription was kept")
	}
	// KeepSubscriptions false ends the subscriber's own, not the other session's.
	req.KeepSubscriptions = false
	if st := sub(sessions[1]); st != im.Success || x.server.Subscriptions() != 4 {
		t.Fatalf("%v, %d subscriptions", st, x.server.Subscriptions())
	}
	if _, _, ok := x.server.SubscriptionIntervals(ids[sessions[1]][0]); ok {
		t.Fatal("KeepSubscriptions false kept the subscriber's subscription")
	}
	x.server.CloseSubscriptions()
	if x.server.Subscriptions() != 0 {
		t.Fatal("subscriptions after close")
	}
}

// Arbitrary Subscribe Requests over the network, then changes, events and time: no panic,
// every report decodes (OnMessage checks) and the table stays within its bound.
func FuzzSubscribe(f *testing.F) {
	for _, m := range []im.SubscribeRequest{
		roundtripRequest(0, 1, true),
		{MaxIntervalCeiling: 2, ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{{}}, EventRequests: []im.EventPath{{IsUrgent: dm.Some(true)}}}},
	} {
		b, _ := m.Encode()
		f.Add(b, byte(0))
	}
	f.Fuzz(func(t *testing.T, b []byte, answer byte) {
		if len(b) > im.MaxPayload {
			return // the client could not send it
		}
		x := newSubWorld(t)
		x.answer = func(im.ReportData) (uint8, []byte, bool) {
			switch answer % 4 {
			case 1:
				return 0, nil, false
			case 2:
				return im.OpStatusResponse, []byte{0x15, 0x24, 0x00, answer, 0x18}, true
			}
			s, _ := im.StatusResponse{Status: im.Success}.Encode()
			return im.OpStatusResponse, s, true
		}
		for range 3 {
			x.ctrl.Request(x.sess, im.OpSubscribeRequest, b)
			x.w.Run(time.Second)
		}
		x.generateEvents(t)
		x.server.MarkDirty(im.AttributePath{})
		x.advance(5 * time.Second)
		if x.server.Subscriptions() > im.DefaultMaxSubscriptions {
			t.Fatalf("%d subscriptions", x.server.Subscriptions())
		}
	})
}

// Port of TestReportTiming of connectedhomeip src/app/tests/TestReportScheduler.cpp:330 at
// 3e201930, through reports instead of the scheduler's internals: a dirty subscription (1, 2)
// reports at its min interval, clean ones (0, 3) at their max interval.
func TestCHIPReportTiming(t *testing.T) {
	x := newSubWorld(t)
	ids := map[uint32]int{}
	for i, c := range []struct{ min, max uint16 }{{1, 2}, {0, 3}, {0, 3}} {
		_, resp, st := x.subscribe(t, im.SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: c.min, MaxIntervalCeiling: c.max,
			ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, uint32(i+1))}}})
		if resp == nil {
			t.Fatal(st)
		}
		ids[resp.SubscriptionID] = i + 1
	}
	x.server.MarkDirty(ap(kTestEndpointID, kTestClusterID, 1)) // readHandler1->ForceDirtyState()
	x.got = nil
	who := func() map[int]int {
		n := map[int]int{}
		for _, r := range x.got {
			n[ids[r.SubscriptionID.Or(0)]]++
		}
		x.got = nil
		return n
	}
	x.advance(900 * time.Millisecond)
	if n := who(); len(n) != 0 {
		t.Fatalf("before 1 s: %v", n)
	}
	x.advance(200 * time.Millisecond) // :356 1.1 s: only the dirty one
	if n := who(); len(n) != 1 || n[1] != 1 {
		t.Fatalf("at 1.1 s: %v", n)
	}
	x.advance(2000 * time.Millisecond) // :366 3.1 s: the clean ones at their max, the first at its next max
	if n := who(); n[1] != 1 || n[2] != 1 || n[3] != 1 {
		t.Fatalf("at 3.1 s: %v", n)
	}
}

// A subscriber that never answers its reports holds at most MaxReportsPerSession exchanges,
// whatever the number of its subscriptions; the others wait for a slot.
func TestSpecReportsInFlightBounded(t *testing.T) {
	x := newSubWorld(t)
	for i := range 10 {
		req := im.SubscribeRequest{KeepSubscriptions: true, MaxIntervalCeiling: 1,
			ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, uint32(i%4+1))}}}
		if _, resp, st := x.subscribe(t, req); resp == nil {
			t.Fatal(st)
		}
		x.w.Run(time.Second) // acknowledgements free the Subscribe exchanges
	}
	x.answer = func(im.ReportData) (uint8, []byte, bool) { return 0, nil, false }
	for range 5 {
		x.advance(time.Second)
		if n := x.server.ReportsInFlight(); n > im.MaxReportsPerSession {
			t.Fatalf("%d reports in flight on one session", n)
		}
	}
	// Silent until the response timeout: all of them end, and the slots are free again.
	x.advance(5 * time.Minute)
	if x.server.Subscriptions() != 0 || x.server.ReportsInFlight() != 0 {
		t.Fatalf("%d subscriptions, %d reports in flight", x.server.Subscriptions(), x.server.ReportsInFlight())
	}
}

// A full exchange pool delays a report; it does not end the subscription.
func TestSpecReportWaitsForExchange(t *testing.T) {
	x := newSubWorld(t)
	if _, resp, st := x.subscribe(t, roundtripRequest(0, 60, true)); resp == nil {
		t.Fatal(st)
	}
	x.w.Run(time.Second)
	sess := x.dev.SM.Find(x.sess.PeerSessionID())
	var held []*exchange.Exchange
	for {
		e, err := x.dev.Ex.NewExchange(sess, x)
		if err != nil {
			break
		}
		held = append(held, e)
	}
	x.got = nil
	x.server.MarkDirty(ap(kTestEndpointID, kTestClusterID, 1))
	x.advance(3 * time.Second)
	if x.server.Subscriptions() != 1 || len(x.got) != 0 {
		t.Fatalf("pool full: %d subscriptions, %d reports", x.server.Subscriptions(), len(x.got))
	}
	for _, e := range held {
		e.Close()
	}
	x.advance(2 * time.Second)
	if d, _ := countAttrs(x.got); d != 1 {
		t.Fatalf("after the pool freed: %d attributes", d)
	}
}

// An urgent event the subscriber may not read does not trigger an early report: the
// report would tell that the event happened (8.5 with 8.4.3.2 step 6.a).
func TestSpecUrgentEventNeedsAccess(t *testing.T) {
	x := newSubWorld(t)
	_, resp, st := x.subscribe(t, im.SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 3600, ReadRequest: im.ReadRequest{
		EventRequests: []im.EventPath{{Endpoint: dm.Some[uint16](kTestEventEndpointID), Cluster: dm.Some(kTestEventClusterID), IsUrgent: dm.Some(true)}}}})
	if resp == nil {
		t.Fatal(st)
	}
	x.deny = func(p access.RequestPath) bool { return p.Cluster == kTestEventClusterID }
	x.got = nil
	x.generateEvents(t)
	x.advance(10 * time.Second)
	if len(x.got) != 0 {
		t.Fatalf("%d reports for events the subscriber cannot read", len(x.got))
	}
}

// Access revoked after Subscribe (an ACL change): a concrete path gets UNSUPPORTED_ACCESS,
// a wildcard is left out, events are not sent (8.4.3.2 steps 1.b, 1.c, 6.a on each report).
func TestSpecSubscribeAccessRevoked(t *testing.T) {
	x := newSubWorld(t)
	req := im.SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 60, ReadRequest: im.ReadRequest{
		AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 1),
			{Endpoint: dm.Some[uint16](kTestEndpointID), Cluster: dm.Some[uint32](kTestClusterID)}},
		EventRequests: []im.EventPath{{Endpoint: dm.Some[uint16](kTestEventEndpointID), Cluster: dm.Some(kTestEventClusterID)}}}}
	if _, resp, st := x.subscribe(t, req); resp == nil {
		t.Fatal(st)
	}
	x.deny = func(p access.RequestPath) bool {
		return p.Cluster == kTestClusterID || p.Cluster == kTestEventClusterID
	}
	x.got = nil
	x.generateEvents(t)
	x.server.MarkDirty(im.AttributePath{Endpoint: dm.Some[uint16](kTestEndpointID), Cluster: dm.Some[uint32](kTestClusterID)})
	x.advance(2 * time.Second)
	d, st := countAttrs(x.got)
	if len(x.got) != 1 || d != 0 || st != 1 || countEvents(x.got) != 0 {
		t.Fatalf("%d reports, %d data, %d statuses, %d events", len(x.got), d, st, countEvents(x.got))
	}
	if s := x.got[0].AttributeReports[0].Status; s.Status.Status != im.UnsupportedAccess || s.Path.Attribute.Or(0) != 1 {
		t.Fatalf("status %+v", s)
	}
}

// A value that fits a Read message alone must also fit a Report with a SubscriptionId: every
// size up to the largest single value reaches the subscriber, in the priming report and after
// a change (TC_CADMIN_1_19: the Fabrics list grew into the gap and the subscription ended).
func TestSubscriptionReportFitsLargestValue(t *testing.T) {
	for n := im.MaxPayload - 40; n <= im.MaxPayload; n++ {
		x := newSubWorld(t)
		value, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindBytes, Bytes: bytes.Repeat([]byte{7}, n)}})
		x.cluster.values[1] = value
		read, err := x.server.Read(&im.Context{Subject: pase}, im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 1)}})
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := read.Messages()
		if err != nil {
			t.Fatal(err)
		}
		if r, _ := im.DecodeReportData(msgs[0]); len(r.AttributeReports) != 1 || r.AttributeReports[0].Data == nil {
			continue // too large for any message: a status, as before
		}
		req := im.SubscribeRequest{MinIntervalFloor: 0, MaxIntervalCeiling: 10,
			ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 1)}}}
		reports, resp, st := x.subscribe(t, req)
		if resp == nil || st != im.Success {
			t.Fatalf("value of %d bytes: subscription failed (%v)", n, st)
		}
		if d, _ := countAttrs(reports); d != 1 {
			t.Fatalf("value of %d bytes: priming %d values", n, d)
		}
		x.got = nil
		x.cluster.version++
		x.server.CheckVersions()
		x.advance(time.Second)
		if d, _ := countAttrs(x.got); d != 1 || x.server.Subscriptions() != 1 {
			t.Fatalf("value of %d bytes: %d values after a change, %d subscriptions", n, d, x.server.Subscriptions())
		}
	}
}

package client

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type subLog struct {
	reports     []Report
	established []uint32
	errs        []error
	retryIn     []time.Duration
	defunct     int
	sessions    int
}

func (x *world) subscribe(req im.SubscribeRequest, resub bool) (*Subscription, *subLog) {
	x.t.Helper()
	l := &subLog{}
	s, err := x.e.Subscribe(SubscribeParams{Request: req, Resubscribe: resub,
		Session: func(done func(*session.Secure, error)) {
			l.sessions++
			done(x.sess, nil)
		},
		Defunct:       func(*session.Secure) { l.defunct++ },
		OnReport:      func(r Report) { l.reports = append(l.reports, r) },
		OnEstablished: func(id uint32, _ time.Duration) { l.established = append(l.established, id) },
		OnError:       func(err error, d time.Duration) { l.errs = append(l.errs, err); l.retryIn = append(l.retryIn, d) },
	})
	if err != nil {
		x.t.Fatal(err)
	}
	x.w.Run(time.Millisecond)
	return s, l
}

func subReq(paths ...im.AttributePath) im.SubscribeRequest {
	return im.SubscribeRequest{MinIntervalFloor: 0, MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{AttributeRequests: paths, FabricFiltered: true}}
}

// Ports of the subscription client cases of connectedhomeip src/app/tests/TestReadInteraction.cpp
// at 3e201930.

// TestSubscribeRoundtrip (:2723): priming report, SubscribeResponse, a change reported,
// keep-alive reports at max interval keep it alive; Close ends it, and the publisher's next
// report is answered INVALID_SUBSCRIPTION so it drops the subscription (TestShutdownSubscription :5967).
func TestCHIPSubscribeRoundtrip(t *testing.T) {
	x := newWorld(t)
	x.c.set(attrInt8u, []tlv.Value{{Kind: tlv.KindUint, Uint: 1}})
	s, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	if len(l.established) != 1 || len(l.reports) != 1 || len(l.reports[0].Attributes) != 1 {
		t.Fatalf("%+v", l)
	}
	if id, active := s.ID(); !active || id != l.established[0] || x.server.Subscriptions() != 1 {
		t.Fatal("not active")
	}
	x.c.set(attrInt8u, []tlv.Value{{Kind: tlv.KindUint, Uint: 2}})
	x.server.CheckVersions()
	x.w.Run(time.Second)
	if len(l.reports) != 2 {
		t.Fatalf("%d reports", len(l.reports))
	}
	if v, _ := Decode(l.reports[1].Attributes[0], DecodeUint8); v != 2 {
		t.Fatal(v)
	}
	// An hour of keep-alives: no error, no resubscription.
	x.w.Run(time.Hour)
	if len(l.errs) != 0 || len(l.established) != 1 {
		t.Fatalf("%+v", l)
	}
	s.Close()
	x.c.set(attrInt8u, []tlv.Value{{Kind: tlv.KindUint, Uint: 3}})
	x.server.CheckVersions()
	x.w.Run(time.Minute)
	if x.server.Subscriptions() != 0 || len(l.reports) != 2 {
		t.Fatalf("server keeps %d subscriptions, %d reports", x.server.Subscriptions(), len(l.reports))
	}
	x.noExchanges()
}

// A list over several chunks in subscription reports is joined, priming and later
// (TestReadChunking.cpp TestListChunking :543 through a subscription).
func TestCHIPSubscribeChunkedList(t *testing.T) {
	x := newWorld(t)
	x.c.set(attrListInt, u8list(500))
	_, l := x.subscribe(subReq(path(1, testCluster, attrListInt)), false)
	x.c.set(attrListInt, u8list(700))
	x.server.CheckVersions()
	x.w.Run(time.Second)
	if len(l.reports) != 2 {
		t.Fatalf("%d reports", len(l.reports))
	}
	for i, n := range []int{500, 700} {
		v, err := Decode(l.reports[i].Attributes[0], List(DecodeUint8))
		if err != nil || len(v) != n {
			t.Fatalf("report %d: %d %v", i, len(v), err)
		}
	}
}

// scriptSub answers a SubscribeRequest with the given messages.
func (x *world) scriptSub(msgs ...stacktest.Msg) *scripted {
	return x.script(func(op uint8, _ []byte) []stacktest.Msg {
		if op == im.OpSubscribeRequest {
			return msgs
		}
		return nil
	})
}

func primingReport(t *testing.T, id uint32, more bool) stacktest.Msg {
	b, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindUint, Uint: 1}})
	return stacktest.Msg{Opcode: im.OpReportData, Payload: enc(t, im.ReportData{SubscriptionID: dm.Some(id), MoreChunked: more,
		AttributeReports: []im.AttributeReport{{Data: &im.AttributeData{Path: path(1, testCluster, attrInt8u), Data: b}}}})}
}

func TestCHIPSubscribeClientReceiveInvalidStatusResponse(t *testing.T) { // :4962, WellFormedStatusResponse :5056
	x := newWorld(t)
	sc := x.scriptSub(stacktest.Msg{Opcode: im.OpStatusResponse, Payload: enc(t, im.StatusResponse{Status: im.Busy})})
	_, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	x.run()
	if len(l.errs) != 1 || !errors.Is(l.errs[0], im.Busy) || len(sc.got) != 2 { // our INVALID_ACTION back
		t.Fatalf("%+v %v", l, sc.got)
	}
}

func TestCHIPSubscribeClientReceiveInvalidReportMessage(t *testing.T) { // :5149: an empty ReportData
	x := newWorld(t)
	sc := x.scriptSub(stacktest.Msg{Opcode: im.OpReportData, Payload: enc(t, im.ReportData{})})
	_, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	x.run()
	if len(l.errs) != 1 || !errors.Is(l.errs[0], ErrMalformed) || len(sc.got) != 2 {
		t.Fatalf("%+v %v", l, sc.got)
	}
}

func TestCHIPSubscribeClientReceiveInvalidSubscribeResponseMessage(t *testing.T) { // :5315
	x := newWorld(t)
	sc := x.scriptSub(primingReport(t, 5, false),
		stacktest.Msg{Opcode: im.OpSubscribeResponse, Payload: enc(t, im.SubscribeResponse{SubscriptionID: 6, MaxInterval: 10})})
	_, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	x.run()
	if len(l.errs) != 1 || len(l.established) != 0 {
		t.Fatalf("%+v", l)
	}
	if sc.got[len(sc.got)-1] != im.OpStatusResponse { // INVALID_SUBSCRIPTION back
		t.Fatal(sc.got)
	}
}

func TestCHIPReadChunkingInvalidSubscriptionId(t *testing.T) { // :5487: the second priming chunk has another ID
	x := newWorld(t)
	x.scriptSub(primingReport(t, 5, true), primingReport(t, 6, false))
	_, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	x.run()
	if len(l.errs) != 1 || !errors.Is(l.errs[0], ErrMalformed) || len(l.established) != 0 {
		t.Fatalf("%+v", l)
	}
}

// TestSubscribeClientReceiveUnsolicitedReportMessageWithInvalidSubscriptionId (:5409) and
// UnsolicitedInvalidReportMessage (:5242): a report on a new exchange for an unknown
// subscription is answered INVALID_SUBSCRIPTION; one without an ID INVALID_ACTION.
func TestCHIPUnsolicitedReports(t *testing.T) {
	x := newWorld(t)
	for _, c := range []struct {
		rd   im.ReportData
		want im.Status
	}{{im.ReportData{SubscriptionID: dm.Some[uint32](0x1234)}, im.InvalidSubscription}, {im.ReportData{}, im.InvalidAction}} {
		call := x.dev.Request(x.devSession(), im.OpReportData, enc(t, c.rd))
		x.run()
		if len(call.Got) != 1 || statusOf(call.Got[0].Opcode, call.Got[0].Payload) != c.want {
			t.Fatalf("%+v", call.Got)
		}
	}
	// A report from another node for a live subscription ID is not taken either.
	s, _ := x.subscribe(subReq(path(1, testCluster, attrInt8u)), false)
	id, _ := s.ID()
	if s.matches(id, nil) {
		t.Fatal("matched without a session")
	}
}

func (x *world) devSession() *session.Secure {
	for id := uint16(1); id < 0xFFFF; id++ {
		if s := x.dev.SM.Find(id); s != nil && s.Active() {
			return s
		}
	}
	x.t.Fatal("no device session")
	return nil
}

// Liveness (ReadClient::OnLivenessTimeoutCallback :1099): the device goes silent; past max
// interval plus the round trip the subscription is lost, the session reported defunct,
// the first resubscription follows at once (ResubscribeDelay(0) = 0), later ones back off,
// and when the device answers again the subscription is back.
func TestSubscribeLivenessAndResubscribe(t *testing.T) {
	x := newWorld(t)
	_, l := x.subscribe(subReq(path(1, testCluster, attrInt8u)), true)
	if len(l.established) != 1 {
		t.Fatal("not established")
	}
	x.w.Net.Drop = func(p transportPacket) bool { return p.From == x.dev.Addr }
	x.w.RunUntil(func() bool { return len(l.errs) >= 3 }, 10*time.Minute)
	if len(l.errs) < 3 || l.defunct < 2 || l.retryIn[0] != 0 || l.retryIn[1] < 3*time.Second || l.retryIn[1] >= 10*time.Second {
		t.Fatalf("errs %v retry %v defunct %d", l.errs, l.retryIn, l.defunct)
	}
	if !errors.Is(l.errs[0], ErrTimeout) {
		t.Fatal(l.errs[0])
	}
	x.w.Net.Drop = nil
	x.w.RunUntil(func() bool { return len(l.established) == 2 }, 10*time.Minute)
	if len(l.established) != 2 || len(l.reports) < 2 {
		t.Fatalf("%+v", l)
	}
	// Established again: the backoff starts over.
	x.w.Net.Drop = func(p transportPacket) bool { return p.From == x.dev.Addr }
	n := len(l.retryIn)
	x.w.RunUntil(func() bool { return len(l.retryIn) > n }, 10*time.Minute)
	if l.retryIn[n] != 0 {
		t.Fatalf("backoff not reset: %v", l.retryIn)
	}
}

// ResubscribeDelay is ComputeTimeTillNextSubscription (ReadClient.cpp:145) with the
// CHIPConfig.h defaults: [30%, 100%) of Fibonacci(n)·10 s up to index 14, then 5538 s.
func TestCHIPResubscribeDelay(t *testing.T) {
	fib := []uint64{0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377}
	for n, f := range fib {
		max := time.Duration(f) * 10 * time.Second
		lo, hi := ResubscribeDelay(n, 0), ResubscribeDelay(n, 0xFFFFFFFF)
		if f == 0 {
			if lo != 0 || hi != 0 {
				t.Fatal(n, lo, hi)
			}
			continue
		}
		if lo != max*30/100 || hi >= max || hi < lo {
			t.Fatalf("n %d: [%v, %v] max %v", n, lo, hi, max)
		}
	}
	if d := ResubscribeDelay(15, 0); d != 5538*time.Second*30/100 {
		t.Fatal(d)
	}
	if d := ResubscribeDelay(1000, 0xFFFFFFFF); d >= 5538*time.Second {
		t.Fatal(d)
	}
}

// TestReadClientGetMinEventNumber (:1846): a resubscription asks only for events after the
// last one received.
func TestCHIPResubscribeEventMin(t *testing.T) {
	x := newWorld(t)
	ev := im.ConcreteEventPath{Endpoint: 1, Cluster: testCluster, Event: 0}
	for i := 0; i < 3; i++ {
		if _, err := x.events.Log(ev, im.PriorityInfo, 0, fields{}); err != nil {
			t.Fatal(err)
		}
	}
	req := im.SubscribeRequest{MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{
		EventRequests: []im.EventPath{{Endpoint: dm.Some[uint16](1), Cluster: dm.Some[uint32](testCluster)}}}}
	s, l := x.subscribe(req, true)
	if len(l.reports) != 1 || len(l.reports[0].Events) != 3 {
		t.Fatalf("%+v", l.reports)
	}
	last := l.reports[0].Events[2].Number
	if s.nextEvent != last+1 {
		t.Fatal(s.nextEvent, last)
	}
	// A resubscription: the new priming report has none of the three again, but a new one.
	if _, err := x.events.Log(ev, im.PriorityInfo, 0, fields{}); err != nil {
		t.Fatal(err)
	}
	s.lost(errors.New("test"), nil)
	x.w.Run(time.Second)
	if len(l.established) != 2 || len(l.reports) != 2 || len(l.reports[1].Events) != 1 || l.reports[1].Events[0].Number != last+1 {
		t.Fatalf("%+v", l.reports)
	}
}

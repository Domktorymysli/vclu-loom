package im_test

// Reports due at the end of a request (Server.reportDue) and the share of report slots a
// session gets. The network is flushed without moving the clock, so only reports started
// by the request itself arrive.

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
)

// subOnFrom subscribes from controller n on s (min 0, max 60 s).
func (x *subWorld) subOnFrom(t *testing.T, n *stacktest.Node, s *session.Secure) uint32 {
	t.Helper()
	saved := x.ctrl
	x.ctrl = n
	defer func() { x.ctrl = saved }()
	return x.subOn(t, s, 0, 60)
}

// subOn subscribes to attribute 2 of the test cluster on s (min, max seconds) and returns the ID.
func (x *subWorld) subOn(t *testing.T, s *session.Secure, min, max uint16) uint32 {
	t.Helper()
	req := im.SubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: min, MaxIntervalCeiling: max,
		ReadRequest: im.ReadRequest{FabricFiltered: true, AttributeRequests: []im.AttributePath{ap(kTestEndpointID, kTestClusterID, 2)}}}
	c := x.ctrl.Request(s, im.OpSubscribeRequest, mustEncode(t, req))
	x.w.Run(time.Millisecond)
	if c.Last().Opcode != im.OpSubscribeResponse {
		t.Fatalf("subscribe: opcode %#x", c.Last().Opcode)
	}
	resp, err := im.DecodeSubscribeResponse(c.Last().Payload)
	if err != nil {
		t.Fatal(err)
	}
	return resp.SubscriptionID
}

// write changes attribute 2 through the handler on s and delivers what follows, clock still.
func (x *subWorld) write(t *testing.T, s *session.Secure, v uint64) {
	t.Helper()
	x.ctrl.Request(s, im.OpWriteRequest, mustEncode(t, wreq(wdata(ap(kTestEndpointID, kTestClusterID, 2), v))))
	x.w.Net.Flush()
}

func (x *subWorld) reportsOf(id uint32) int {
	n := 0
	for _, r := range x.got {
		if r.SubscriptionID.Or(0) == id {
			n++
		}
	}
	return n
}

// The answer to a write is followed by the reports it made due, before any clock tick.
func TestReportDueAfterWrite(t *testing.T) {
	x := newSubWorld(t)
	id := x.subOn(t, x.sess, 0, 60)
	x.got = nil
	x.write(t, x.sess, 9)
	if x.reportsOf(id) != 1 {
		t.Fatalf("%d reports right after the write", x.reportsOf(id))
	}
}

// Min interval 5 s, a write at 1 s: nothing until the timer at 5 s (8.5).
func TestReportDueKeepsMinInterval(t *testing.T) {
	x := newSubWorld(t)
	id := x.subOn(t, x.sess, 5, 60)
	x.advance(time.Second)
	x.got = nil
	x.write(t, x.sess, 9)
	if x.reportsOf(id) != 0 {
		t.Fatal("reported before the min interval")
	}
	x.advance(4 * time.Second)
	if x.reportsOf(id) != 1 {
		t.Fatalf("%d reports at the min interval", x.reportsOf(id))
	}
}

// A second write while the first report waits for its StatusResponse opens no second Report
// transaction for that subscription (one at a time, 8.6).
func TestReportDueOneInFlight(t *testing.T) {
	x := newSubWorld(t)
	id := x.subOn(t, x.sess, 0, 60)
	x.answer = func(im.ReportData) (uint8, []byte, bool) { return 0, nil, false }
	x.got = nil
	x.write(t, x.sess, 9)
	x.write(t, x.sess, 10)
	if n := x.reportsOf(id); n != 1 || x.server.ReportsInFlight() != 1 {
		t.Fatalf("%d reports, %d in flight", n, x.server.ReportsInFlight())
	}
}

// A subscription waiting for a report slot is not started by a later request while the
// slots stay taken; it reports once one is free.
func TestReportDueWaitingSubscription(t *testing.T) {
	x := newSubWorld(t)
	var ids []uint32
	for range im.MaxReportsPerSession + 1 {
		ids = append(ids, x.subOn(t, x.sess, 0, 60))
	}
	silent := true
	x.answer = func(im.ReportData) (uint8, []byte, bool) {
		return im.OpStatusResponse, mustEncode(t, im.StatusResponse{Status: im.Success}), !silent
	}
	x.got = nil
	x.write(t, x.sess, 9)
	x.write(t, x.sess, 10)
	last := ids[len(ids)-1]
	if x.reportsOf(last) != 0 || x.server.ReportsInFlight() != im.MaxReportsPerSession {
		t.Fatalf("waiting subscription reported %d times, %d in flight", x.reportsOf(last), x.server.ReportsInFlight())
	}
	silent = false
	x.advance(31 * time.Second) // the silent reports time out and free their slots
	if x.reportsOf(last) == 0 {
		t.Fatal("waiting subscription never reported")
	}
}

// Two sessions that never answer their reports cannot take every report slot: a third
// subscriber still gets its report (each session has SharedReportsPerSession; more only while
// half of MaxReportsInFlight is free).
func TestReportSlotsShared(t *testing.T) {
	x := newSubWorld(t)
	pair := func(addr string) (*stacktest.Node, *session.Secure) {
		n := x.w.Node(addr)
		n.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return x })
		if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
			Clock: x.w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
			t.Fatal(err) // a responder stops after its PASE session; one per pairing
		}
		s, err := x.w.Pair(n, x.dev, stacktest.Passcode)
		if err != nil {
			t.Fatal(err)
		}
		return n, s
	}
	ctrlB, sessB := pair("fe80::e")
	ctrlC, sessC := pair("fe80::f")
	ctrls := map[*session.Secure]*stacktest.Node{x.sess: x.ctrl, sessB: ctrlB, sessC: ctrlC}
	silent := map[uint32]bool{}
	for _, s := range []*session.Secure{x.sess, sessB} {
		for range im.MaxReportsPerSession {
			silent[x.subOnFrom(t, ctrls[s], s)] = true
		}
	}
	healthy := x.subOnFrom(t, ctrlC, sessC)
	x.answer = func(r im.ReportData) (uint8, []byte, bool) {
		return im.OpStatusResponse, mustEncode(t, im.StatusResponse{Status: im.Success}), !silent[r.SubscriptionID.Or(0)]
	}
	x.got = nil
	ctrlC.Request(sessC, im.OpWriteRequest, mustEncode(t, wreq(wdata(ap(kTestEndpointID, kTestClusterID, 2), 9))))
	x.w.Net.Flush()
	if x.reportsOf(healthy) != 1 {
		t.Fatalf("healthy subscriber got %d reports; %d in flight", x.reportsOf(healthy), x.server.ReportsInFlight())
	}
	if n := x.server.ReportsInFlight(); n > im.MaxReportsInFlight/2+im.SharedReportsPerSession+1 {
		t.Fatalf("%d reports in flight", n)
	}
}

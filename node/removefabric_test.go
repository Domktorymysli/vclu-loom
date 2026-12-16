package node_test

import (
	"errors"
	"testing"
	"time"

	adm "github.com/Domktorymysli/vclu-loom/clusters/administratorcommissioning"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// sessionSubscriber collects the device's reports per controller session.
type sessionSubscriber struct {
	subscriber
	by map[exchange.Session][]im.ReportData
}

func (s *sessionSubscriber) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	n := len(s.reports)
	s.subscriber.OnMessage(e, h, p)
	if len(s.reports) > n {
		s.by[e.Session()] = append(s.by[e.Session()], s.reports[n:]...)
	}
}

// secondFabric opens a window from cs and commissions a second fabric (another CA and
// fabric ID); the rig's CA is then the second one.
func (r *rig) secondFabric(cs *session.Secure) *session.Secure {
	r.t.Helper()
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandOpenBasicCommissioningWindow), &adm.OpenBasicCommissioningWindowRequest{CommissioningTimeout: 180}, true)); st != im.Success {
		r.t.Fatal(st)
	}
	ca, err := testca.New(2, true, fabricID+1, testca.DefaultNotBefore, testca.DefaultNotAfter)
	if err != nil {
		r.t.Fatal(err)
	}
	r.ca, r.fid, r.index = ca, fabricID+1, 2
	return r.commissioned()
}

func (r *rig) subscribeBasic(s *session.Secure) {
	r.t.Helper()
	req := im.SubscribeRequest{MinIntervalFloor: 1, MaxIntervalCeiling: 10, ReadRequest: im.ReadRequest{FabricFiltered: true,
		AttributeRequests: []im.AttributePath{attr(0, bi.ID, uint32(bi.AttributeNodeLabel))},
		EventRequests:     []im.EventPath{{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(bi.ID), Event: dm.Some(uint32(bi.EventLeave)), IsUrgent: dm.Some(true)}}}}
	b, _ := req.Encode()
	c := r.ctrl.Request(s, im.OpSubscribeRequest, b)
	r.w.Run(time.Millisecond)
	if c.Last().Opcode != im.OpSubscribeResponse {
		r.t.Fatalf("subscribe: opcode %#x", c.Last().Opcode)
	}
}

func leaves(t *testing.T, reps []im.ReportData) []uint8 {
	var out []uint8
	for _, rep := range reps {
		for _, e := range rep.EventReports {
			if e.Data != nil && e.Data.Path.Event.Or(0) == uint32(bi.EventLeave) {
				var l bi.LeaveEvent
				eventFields(t, e.Data, &l)
				out = append(out, uint8(l.FabricIndex))
			}
		}
	}
	return out
}

// Node.RemoveFabric does what the RemoveFabric command does (11.18.6.12): the Leave event
// (11.1.6.3), the fabric, its ACL entries, sessions and subscriptions go; the other fabric
// keeps all of it. Removing the last fabric does not open a window (connectedhomeip
// Server::OnFabricRemoved neither); OpenCommissioningWindow does.
func TestRemoveFabric(t *testing.T) {
	r := newRig(t)
	cs1 := r.commissioned()
	cs2 := r.secondFabric(cs1)
	sub := &sessionSubscriber{subscriber: subscriber{t: t}, by: map[exchange.Session][]im.ReportData{}}
	r.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })
	r.subscribeBasic(cs1)
	r.subscribeBasic(cs2)
	r.w.Run(2 * time.Second)
	sub.by = map[exchange.Session][]im.ReportData{}

	if err := r.devN.RemoveFabric(7); !errors.Is(err, fabric.ErrNotFound) {
		t.Fatalf("unknown index: %v", err)
	}
	if err := r.devN.RemoveFabric(2); err != nil {
		t.Fatal(err)
	}
	if r.devN.Fabrics().Get(2) != nil || r.devN.Fabrics().Len() != 1 {
		t.Fatal("fabric 2 still in the table")
	}
	if n := r.devN.Sessions().CloseFabric(2); n != 0 {
		t.Fatalf("%d sessions of fabric 2 left open", n)
	}
	r.w.Run(30 * time.Second) // past max interval: only fabric 1's subscription reports
	if got := leaves(t, sub.by[cs1]); len(got) != 1 || got[0] != 2 {
		t.Errorf("fabric 1 subscriber saw Leave %v, want [2]", got)
	}
	if n := len(sub.by[cs2]); n != 0 {
		t.Errorf("%d reports to the removed fabric", n)
	}
	if len(sub.by[cs1]) < 2 {
		t.Errorf("fabric 1 subscription stopped: %d reports", len(sub.by[cs1]))
	}
	// Fabric 1 still works and its ACL is intact; fabric 2's is gone.
	reps := r.read(cs1, attr(0, oc.ID, uint32(oc.AttributeCommissionedFabrics)))
	if len(reps) != 1 || reps[0].Data == nil {
		t.Fatalf("read on fabric 1 after the removal: %+v", reps)
	}
	if _, err := r.store.Get("acl-2"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("ACL of fabric 2 kept: %v", err)
	}
	if _, err := r.store.Get("acl-1"); err != nil {
		t.Errorf("ACL of fabric 1: %v", err)
	}

	// The last fabric: no window until the application opens one.
	if err := r.devN.RemoveFabric(1); err != nil {
		t.Fatal(err)
	}
	if r.devN.Fabrics().Len() != 0 || r.devN.WindowOpen() {
		t.Fatalf("after the last fabric: %d fabrics, window open %v", r.devN.Fabrics().Len(), r.devN.WindowOpen())
	}
	if err := r.devN.OpenCommissioningWindow(0); err != nil {
		t.Fatal(err)
	}
	ca, err := testca.New(3, true, fabricID+2, testca.DefaultNotBefore, testca.DefaultNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	r.ca, r.fid, r.index = ca, fabricID+2, 3 // indexes are not reused at once (CHIP FabricTable)
	r.commissioned()
}

// RemoveFabric from another goroutine runs on the loop (Do); run with -race.
func TestRemoveFabricFromOtherGoroutine(t *testing.T) {
	n, _ := loopNode(t, storage.NewMemory(), nil)
	done := make(chan error)
	go func() { done <- n.RemoveFabric(1) }()
	if err := <-done; !errors.Is(err, fabric.ErrNotFound) {
		t.Fatalf("no fabric: %v", err)
	}
}

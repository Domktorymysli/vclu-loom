package node_test

import (
	"testing"
	"time"

	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	"github.com/Domktorymysli/vclu-loom/session"
)

// CASESessions counts the active CASE sessions, from any goroutine.
func TestCASESessions(t *testing.T) {
	r := newRig(t)
	if r.devN.CASESessions() != 0 {
		t.Fatal("sessions before commissioning")
	}
	r.commissioned()
	if _, err := r.caseSession(); err != nil {
		t.Fatal(err)
	}
	if got := r.devN.CASESessions(); got != 2 {
		t.Fatalf("CASESessions = %d, want 2", got)
	}
	if got := r.devN.Sessions().Count(session.PASE); got != 0 {
		t.Fatalf("PASE sessions after CommissioningComplete: %d", got)
	}
}

// Close sends CloseSession (4.11.1.4) on each session after the ShutDown report: a
// controller drops its session at once (connectedhomeip UnsolicitedStatusHandler marks it
// for eviction) and makes a new CASE for its next request, instead of sending it on a
// session the restarted node does not know and waiting out its response timeout.
func TestCloseSendsCloseSession(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	cs2, err := r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	r.devN.Close()
	r.w.Run(time.Millisecond)
	if cs.Active() || cs2.Active() {
		t.Fatal("controller sessions still active after the node closed")
	}
	if n := r.ctrl.SM.Count(session.CASE); n != 0 {
		t.Fatalf("controller keeps %d CASE sessions", n)
	}
	_ = r.conn.Close()
	r.start()
	cs3, err := r.caseSession()
	if err != nil {
		t.Fatalf("CASE after restart: %v", err)
	}
	if reps := r.read(cs3, attr(0, bi.ID, uint32(bi.AttributeVendorName))); len(reps) != 1 {
		t.Fatalf("%+v", reps)
	}
}

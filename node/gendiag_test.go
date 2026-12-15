package node_test

import (
	"testing"
	"time"

	gd "github.com/Domktorymysli/vclu-loom/clusters/generaldiagnostics"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// General Diagnostics, mandatory on the Root Node (TC_DeviceConformance IDM-10.5): the steps of
// Test_TC_DGGEN_2_1.yaml that need no operator (RebootCount, UpTime, TestEventTriggersEnabled,
// NetworkInterfaces), TestEventTrigger without a key (Test_TC_ACE_1_1.yaml step 7:
// CONSTRAINT_ERROR), TimeSnapshot (TC_DGGEN_2_4), BootReason (11.12.8.4) and RebootCount after a restart.
func TestSpecGeneralDiagnostics(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	u := func(a gd.AttributeID) uint64 {
		t.Helper()
		reps := r.read(cs, attr(0, gd.ID, uint32(a)))
		if len(reps) != 1 || reps[0].Data == nil {
			t.Fatalf("attribute %#x: %+v", a, reps)
		}
		rd := tlv.NewReader(reps[0].Data.Data)
		_ = rd.Next()
		if a == gd.AttributeTestEventTriggersEnabled {
			v, err := rd.Bool()
			if err != nil || v {
				t.Fatalf("TestEventTriggersEnabled %v %v", v, err)
			}
			return 0
		}
		v, err := rd.Uint()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if n := u(gd.AttributeRebootCount); n != 1 {
		t.Errorf("RebootCount %d after the first boot", n)
	}
	up := u(gd.AttributeUpTime)
	r.w.RunUntil(func() bool { return false }, 3*time.Second)
	if u(gd.AttributeUpTime) < up+3 {
		t.Error("UpTime does not count seconds")
	}
	u(gd.AttributeTestEventTriggersEnabled)

	reps := r.read(cs, attr(0, gd.ID, uint32(gd.AttributeNetworkInterfaces)))
	rd := tlv.NewReader(reps[0].Data.Data)
	_ = rd.Next()
	_ = rd.Enter()
	var n gd.NetworkInterface
	if rd.Next() != nil || n.DecodeTLV(rd) != nil || n.Name == "" || !n.IsOperational || n.Type != gd.InterfaceTypeEthernet ||
		len(n.HardwareAddress) != 6 {
		t.Errorf("NetworkInterfaces %+v", n)
	}

	ib := r.invoke(cs, gd.ID, uint32(gd.CommandTestEventTrigger), &gd.TestEventTriggerRequest{EnableKey: make([]byte, 16)}, false)
	if status(ib) != im.ConstraintError {
		t.Errorf("TestEventTrigger: %v", status(ib))
	}
	var snap gd.TimeSnapshotResponse
	r.response(r.invoke(cs, gd.ID, uint32(gd.CommandTimeSnapshot), &gd.TimeSnapshotRequest{}, false), &snap)
	if snap.SystemTimeMs < 3000 || !snap.PosixTimeMs.IsNull() {
		t.Errorf("TimeSnapshot %+v", snap)
	}
	evs := r.readEvents(cs, evPath(gd.ID, uint32(gd.EventBootReason)))
	if len(evs) != 1 || evs[0].Data == nil || evs[0].Data.Priority != uint8(im.PriorityCritical) {
		t.Fatalf("BootReason: %+v", evs)
	}

	r.devN.Close()
	r.w.Run(time.Millisecond)
	_ = r.conn.Close()
	r.start()
	if cs, _ = r.caseSession(); cs == nil {
		t.Fatal("no CASE after restart")
	}
	if n := u(gd.AttributeRebootCount); n != 2 {
		t.Errorf("RebootCount %d after a restart", n)
	}
}

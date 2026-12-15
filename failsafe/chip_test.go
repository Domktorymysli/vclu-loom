package failsafe

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// Ports of connectedhomeip src/app/tests/TestFailSafeContext.cpp at 3e201930
// (vendored in third_party/connectedhomeip/im-tests).

const (
	kTestAccessingFabricIndex1 = 1
	kTestAccessingFabricIndex2 = 2
)

var epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func TestCHIPArmFailSafe(t *testing.T) { // TestFailSafeContext_ArmFailSafe (:68)
	c := New(clock.NewFake(epoch), nil, 0)
	if err := c.Arm(kTestAccessingFabricIndex1, time.Second); err != nil {
		t.Fatal(err)
	}
	if !c.Armed() || c.State().Fabric != kTestAccessingFabricIndex1 || !c.ArmedFor(kTestAccessingFabricIndex1) || c.ArmedFor(kTestAccessingFabricIndex2) {
		t.Fatal("armed state")
	}
	c.Disarm()
	if c.Armed() {
		t.Fatal("still armed")
	}
}

func TestCHIPNocCommandInvoked(t *testing.T) { // TestFailSafeContext_NocCommandInvoked (:83)
	c := New(clock.NewFake(epoch), nil, 0)
	_ = c.Arm(kTestAccessingFabricIndex1, time.Second)
	if s := c.State(); s.Fabric != kTestAccessingFabricIndex1 || s.AddNOC || s.NOCInvoked() || s.UpdateNOC {
		t.Fatal("fresh state")
	}
	c.AddNOCInvoked(kTestAccessingFabricIndex2)
	if s := c.State(); !s.NOCInvoked() || !s.AddNOC || s.Fabric != kTestAccessingFabricIndex2 {
		t.Fatal("after AddNOC")
	}
	c.UpdateNOCInvoked()
	if s := c.State(); !s.NOCInvoked() || !s.UpdateNOC {
		t.Fatal("after UpdateNOC")
	}
	c.Disarm()
	if s := c.State(); s.AddNOC || s.NOCInvoked() || s.UpdateNOC {
		t.Fatal("disarm kept flags")
	}
}

// TestFailSafeContext_MiscellaneousElementFlagsWork (:107): the flags we keep
// (AddTrustedRootCertificate, CSR for UpdateNOC); the TC and VID verification
// flags belong to features not implemented.
func TestCHIPMiscellaneousElementFlags(t *testing.T) {
	c := New(clock.NewFake(epoch), nil, 0)
	_ = c.Arm(kTestAccessingFabricIndex1, time.Second)
	if s := c.State(); s.AddTrustedRoot || s.CSRForUpdate {
		t.Fatal("fresh")
	}
	c.AddTrustedRootInvoked()
	if s := c.State(); !s.AddTrustedRoot || s.CSRForUpdate {
		t.Fatal("root")
	}
	c.SetCSRForUpdate(true)
	if !c.State().CSRForUpdate {
		t.Fatal("csr true")
	}
	c.SetCSRForUpdate(false)
	if s := c.State(); s.CSRForUpdate || !s.AddTrustedRoot {
		t.Fatal("csr false")
	}
	c.SetCSRForUpdate(true)
	c.Disarm()
	if s := c.State(); s.AddTrustedRoot || s.CSRForUpdate {
		t.Fatal("disarm kept flags")
	}
}

package fabric

// Ports of connectedhomeip tests at 3e201930b3019c69194a6cc46f3505584dffdde0; each names its
// file and line. See CONFORMANCE.md.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// TestFabricTable.cpp:284 TestLastKnownGoodTimeInit: a fresh table starts at the build time.
func TestCHIPLastKnownGoodTimeInit(t *testing.T) {
	build := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tb := newTable(t, storage.NewMemory(), build)
	if !tb.LastKnownGood().Equal(build) {
		t.Fatalf("LKGT %v, want %v", tb.LastKnownGood(), build)
	}
}

// TestFabricTable.cpp:300 TestCollidingFabrics: two NOCs of one root and fabric ID are refused
// unless colliding fabrics are permitted; then both identities are found.
func TestCHIPCollidingFabrics(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	if _, err := tb.Add(chipFabric(t, "Node01_01")); err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Add(chipFabric(t, "Node01_02")); !errors.Is(err, ErrExists) {
		t.Fatalf("colliding fabric: %v", err)
	}
	tb.cfg.PermitColliding = true
	if _, err := tb.Add(chipFabric(t, "Node01_02")); err != nil {
		t.Fatal(err)
	}
	root := vec(t, "sTestCert_Root01_PublicKey")
	for _, node := range []uint64{node01_01, node01_02} {
		if tb.FindIdentity(root, fabric1D, node) == nil {
			t.Errorf("identity %X not found", node)
		}
	}
}

// TestFabricTable.cpp:351 TestUpdateLastKnownGoodTime, the commit paths: adding a fabric moves
// Last Known Good Time to the certificates' not-before only when that is later than the build
// time, and the value persists.
func TestCHIPUpdateLastKnownGoodTime(t *testing.T) {
	nb := epoch(testCertNotBefore)
	for _, c := range []struct {
		build uint32
		want  uint32
	}{
		{nb + 1, nb + 1}, {nb + 1000, nb + 1000}, {nb + 1000000, nb + 1000000}, // :366
		{nb, nb}, {nb - 1, nb}, {nb - 1000, nb}, {nb - 1000000, nb}, // :434
	} {
		s := storage.NewMemory()
		tb := newTable(t, s, cert.EpochTime(c.build))
		if got := epoch(tb.LastKnownGood()); got != c.build {
			t.Fatalf("build %d: initial LKGT %d", c.build, got)
		}
		if _, err := tb.Add(chipFabric(t, "Node01_01")); err != nil {
			t.Fatal(err)
		}
		if got := epoch(tb.LastKnownGood()); got != c.want {
			t.Fatalf("build %d: LKGT %d, want %d", c.build, got, c.want)
		}
		if got := epoch(newTable(t, s, cert.EpochTime(c.build)).LastKnownGood()); got != c.want {
			t.Fatalf("build %d: reloaded LKGT %d, want %d", c.build, got, c.want)
		}
	}
}

// TestFabricTable.cpp:512 TestSetLastKnownGoodTime: never before the build time or an installed
// certificate's not-before; the current value and later ones are accepted and persisted.
func TestCHIPSetLastKnownGoodTime(t *testing.T) {
	nb := epoch(testCertNotBefore)
	for _, build := range []uint32{nb - 100000, nb + 100000} {
		s := storage.NewMemory()
		tb := newTable(t, s, cert.EpochTime(build))
		if _, err := tb.Add(chipFabric(t, "Node01_01")); err != nil {
			t.Fatal(err)
		}
		initial := max(build, nb)
		if got := epoch(tb.LastKnownGood()); got != initial {
			t.Fatalf("initial %d, want %d", got, initial)
		}
		for _, bad := range []uint32{build - 1000, nb - 1000} {
			if err := tb.SetLastKnownGood(cert.EpochTime(bad)); !errors.Is(err, ErrTime) {
				t.Fatalf("set %d: %v", bad, err)
			}
			if got := epoch(tb.LastKnownGood()); got != initial {
				t.Fatalf("changed to %d", got)
			}
		}
		if err := tb.SetLastKnownGood(cert.EpochTime(initial)); err != nil {
			t.Fatal(err)
		}
		later := initial + 1000
		if err := tb.SetLastKnownGood(cert.EpochTime(later)); err != nil || epoch(tb.LastKnownGood()) != later {
			t.Fatalf("set later: %v", err)
		}
		if got := epoch(newTable(t, s, cert.EpochTime(build)).LastKnownGood()); got != later {
			t.Fatalf("persisted %d, want %d", got, later)
		}
	}
}

// TestFabricTable.cpp:605 FailAddNocAndUpdateNocIfIcacSubjectDnIsInvalid, tests 1 and 3: the
// RCAC given as ICAC is refused by Add and by peer verification. Test 2 (UpdateNOC) waits for
// the Operational Credentials cluster.
func TestCHIPIcacSubjectDNInvalid(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	n := chipFabric(t, "Node01_02")
	n.ICAC = n.RCAC
	if _, err := tb.Add(n); !errors.Is(err, cert.ErrWrongType) || tb.Len() != 0 {
		t.Fatalf("Add with the RCAC as ICAC: %v", err)
	}
	n.ICAC = nil
	f, err := tb.Add(n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.VerifyPeer(f, n.NOC, n.RCAC); !errors.Is(err, cert.ErrWrongType) {
		t.Fatalf("VerifyPeer with the RCAC as ICAC: %v", err)
	}
}

// TestFabricTable.cpp:1275 TestAddMultipleSameRootDifferentFabricId and :1397
// TestAddMultipleSameFabricIdDifferentRoot: both are separate fabrics at indices 1 and 2.
func TestCHIPAddMultipleFabrics(t *testing.T) {
	ca1, ca2 := newCA(t, true), newCA(t, true)
	for _, c := range []struct {
		name   string
		second *NewFabric
		fabric uint64
	}{
		{"same root, other fabric ID", ptr(issue(t, ca1, 2222, 66)), 2222},
		{"same fabric ID, other root", ptr(issue(t, ca2, 1111, 66)), 1111},
	} {
		s := storage.NewMemory()
		tb := newTable(t, s, time.Time{})
		f1, err := tb.Add(issue(t, ca1, 1111, 55))
		if err != nil {
			t.Fatal(err)
		}
		if f1.Index() != 1 || f1.NodeID() != 55 || f1.FabricID() != 1111 || f1.VendorID() != 0xFFF1 || f1.Label() != "" {
			t.Fatalf("%s: first fabric %d %d %d", c.name, f1.Index(), f1.NodeID(), f1.FabricID())
		}
		f2, err := tb.Add(*c.second)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if tb.Len() != 2 || f2.Index() != 2 || f2.NodeID() != 66 || f2.FabricID() != c.fabric {
			t.Fatalf("%s: second fabric %d %d %d", c.name, f2.Index(), f2.NodeID(), f2.FabricID())
		}
		if got := newTable(t, s, time.Time{}); got.Len() != 2 {
			t.Fatalf("%s: reloaded %d fabrics", c.name, got.Len())
		}
	}
}

func ptr[T any](v T) *T { return &v }

// TestFabricTable.cpp:1494 TestPersistence: two fabrics added, a fresh table loads both with
// their identities, root keys and operational keys (signatures verify), next index 3.
func TestCHIPPersistence(t *testing.T) {
	ca := newCA(t, true)
	caNoICA := newCA(t, false)
	s := storage.NewMemory()
	tb := newTable(t, s, time.Time{})
	n1, n2 := issue(t, ca, 1111, 55), issue(t, caNoICA, 2222, 66)
	for _, n := range []NewFabric{n1, n2} {
		if _, err := tb.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	back := newTable(t, s, time.Time{})
	msg := []byte("hello")
	for i, c := range []struct {
		n            NewFabric
		node, fabric uint64
	}{{n1, 55, 1111}, {n2, 66, 2222}} {
		f := back.Get(uint8(i + 1))
		if f == nil || f.NodeID() != c.node || f.FabricID() != c.fabric || f.VendorID() != 0xFFF1 {
			t.Fatalf("fabric %d after reload: %+v", i+1, f)
		}
		rc, _ := cert.ParseTLV(c.n.RCAC)
		if !bytes.Equal(f.RootPublicKey(), rc.PublicKey) || !bytes.Equal(f.NOC(), c.n.NOC) || !bytes.Equal(f.ICAC(), c.n.ICAC) {
			t.Fatalf("fabric %d: certificates changed", i+1)
		}
		sig, err := f.Sign(msg)
		if err != nil || !mcrypto.Verify(c.n.Key.PublicKey(), msg, sig) {
			t.Fatalf("fabric %d: signature with the reloaded key: %v", i+1, err)
		}
	}
	if idx, _ := back.free(); idx != 3 {
		t.Fatalf("next index %d", idx)
	}
}

// TestFabricTable.cpp:2403 TestFabricLabelChange, without the fail-safe revert and UpdateNOC
// parts: a label is set, persisted, and one over 32 bytes is refused.
func TestCHIPFabricLabelChange(t *testing.T) {
	s := storage.NewMemory()
	tb := newTable(t, s, time.Time{})
	f, err := tb.Add(issue(t, newCA(t, true), 1111, 55))
	if err != nil {
		t.Fatal(err)
	}
	if f.Label() != "" {
		t.Fatal("label not empty")
	}
	if err := tb.SetLabel(1, "acme fabric"); err != nil || f.Label() != "acme fabric" {
		t.Fatalf("SetLabel: %v", err)
	}
	if err := tb.SetLabel(1, "012345678901234567890123456789123456"); !errors.Is(err, ErrLabel) || f.Label() != "acme fabric" {
		t.Fatalf("long label: %v", err)
	}
	if got := newTable(t, s, time.Time{}).Get(1).Label(); got != "acme fabric" {
		t.Fatalf("reloaded label %q", got)
	}
	if err := tb.SetLabel(2, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown index: %v", err)
	}
}

// TestFabricTable.cpp:2537 TestFabricLookup: by root public key and fabric ID; index 0 is none.
func TestCHIPFabricLookup(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	for _, n := range []string{"Node01_01", "Node02_01"} {
		if _, err := tb.Add(chipFabric(t, n)); err != nil {
			t.Fatal(err)
		}
	}
	if f := tb.Find(vec(t, "sTestCert_Root01_PublicKey"), fabric1D); f == nil || f.Index() != 1 {
		t.Fatalf("Root01: %v", f)
	}
	if f := tb.Find(vec(t, "sTestCert_Root02_PublicKey"), fabric1D); f == nil || f.Index() != 2 {
		t.Fatalf("Root02: %v", f)
	}
	if tb.Get(0) != nil {
		t.Fatal("index 0")
	}
}

// TestFabricTable.cpp:2575 ShouldFailSetFabricIndexWithInvalidIndex, :2597 ...WhenInUse and
// :2608 ShouldAddFabricAtRequestedIndex. CHIP's index for the next addition is a field of Add
// here (0 picks the next free one); :2585 (pending fabric) waits for the fail-safe.
func TestCHIPRequestedFabricIndex(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	n := chipFabric(t, "Node02_01")
	n.Index = 255
	if _, err := tb.Add(n); !errors.Is(err, ErrIndex) {
		t.Fatalf("index 255: %v", err)
	}
	n.Index = 2
	if _, err := tb.Add(n); err != nil {
		t.Fatal(err)
	}
	m := chipFabric(t, "Node01_01")
	m.Index = 2
	if _, err := tb.Add(m); !errors.Is(err, ErrIndexInUse) {
		t.Fatalf("index in use: %v", err)
	}
	m.Index = 1
	if _, err := tb.Add(m); err != nil {
		t.Fatal(err)
	}
	if f := tb.Find(vec(t, "sTestCert_Root01_PublicKey"), fabric1D); f == nil || f.Index() != 1 || f.NodeID() != node01_01 {
		t.Fatalf("Node01_01 at %v", f)
	}
	if f := tb.Find(vec(t, "sTestCert_Root02_PublicKey"), fabric1D); f == nil || f.Index() != 2 || f.NodeID() != node02_01 {
		t.Fatalf("Node02_01 at %v", f)
	}
}

// TestFabricTable.cpp:2638 TestFetchCATs: the test NOCs carry no CATs.
func TestCHIPFetchCATs(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	for _, n := range []string{"Node01_01", "Node02_01"} {
		f, err := tb.Add(chipFabric(t, n))
		if err != nil || len(f.CATs()) != 0 {
			t.Fatalf("%s: CATs %v, %v", n, f.CATs(), err)
		}
	}
}

// TestFabricTable.cpp:2668 TestAddNocRootCollision: the same root and fabric ID again is
// ErrExists and changes nothing, stored or in memory; another fabric ID is index 2.
func TestCHIPAddNocRootCollision(t *testing.T) {
	ca := newCA(t, true)
	s := storage.NewMemory()
	tb := newTable(t, s, time.Time{})
	if _, err := tb.Add(issue(t, ca, 1111, 55)); err != nil {
		t.Fatal(err)
	}
	keys, _ := s.Keys()
	if _, err := tb.Add(issue(t, ca, 1111, 55)); !errors.Is(err, ErrExists) || tb.Len() != 1 {
		t.Fatalf("collision: %v", err)
	}
	if after, _ := s.Keys(); len(after) != len(keys) {
		t.Fatalf("storage keys %v -> %v", keys, after)
	}
	if f := tb.Get(1); f.NodeID() != 55 || f.FabricID() != 1111 {
		t.Fatal("fabric 1 changed")
	}
	f, err := tb.Add(issue(t, ca, 2222, 55))
	if err != nil || f.Index() != 2 || !bytes.Equal(f.RootPublicKey(), tb.Get(1).RootPublicKey()) {
		t.Fatalf("second fabric: %v", err)
	}
}

// TestFabricTable.cpp:2828 TestInvalidChaining: a NOC not issued by the ICAC, an ICAC not
// issued by the root and a NOC not issued by the root are refused; the good chains are added.
func TestCHIPInvalidChaining(t *testing.T) {
	for _, withICAC := range []bool{true, false} {
		ca, other := newCA(t, withICAC), newCA(t, withICAC)
		key, _ := mcrypto.GenerateKey()
		good := mustIssueFor(t, ca, key)
		bad := mustIssueFor(t, other, key)
		tb := newTable(t, storage.NewMemory(), time.Time{})
		cases := []NewFabric{{RCAC: good.RCAC, ICAC: good.ICAC, NOC: bad.NOC, Key: key}}
		if withICAC {
			cases = append(cases, NewFabric{RCAC: good.RCAC, ICAC: bad.ICAC, NOC: good.NOC, Key: key})
		}
		for i, n := range cases {
			if _, err := tb.Add(n); err == nil || tb.Len() != 0 {
				t.Fatalf("icac %v case %d accepted", withICAC, i)
			}
		}
		if _, err := tb.Add(good); err != nil {
			t.Fatal(err)
		}
	}
}

// mustIssueFor issues fabric 1111, node 55 from ca for an existing key (both CAs in the
// test sign the same CSR, TestFabricTable.cpp:2848).
func mustIssueFor(t *testing.T, ca *testca.CA, key *mcrypto.PrivateKey) NewFabric {
	t.Helper()
	noc, err := ca.NOC(1111, 55, nil, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	n := NewFabric{Key: key}
	n.RCAC, _ = ca.RCAC.EncodeTLV()
	if ca.ICAC != nil {
		n.ICAC, _ = ca.ICAC.EncodeTLV()
	}
	n.NOC, _ = noc.EncodeTLV()
	return n
}

// TestFabricTable.cpp:3213 DeleteFabricCallsDelegate, the removal part: a removed fabric is
// gone from the table and from storage, and removing it again is ErrNotFound.
func TestCHIPDeleteFabric(t *testing.T) {
	s := storage.NewMemory()
	tb := newTable(t, s, time.Time{})
	if _, err := tb.Add(issue(t, newCA(t, true), 1, 10)); err != nil {
		t.Fatal(err)
	}
	if err := tb.Remove(1); err != nil || tb.Len() != 0 {
		t.Fatalf("Remove: %v", err)
	}
	if err := tb.Remove(1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Remove: %v", err)
	}
	if newTable(t, s, time.Time{}).Len() != 0 {
		t.Fatal("removed fabric reloaded")
	}
	keys, _ := s.Keys()
	for _, k := range keys {
		if k != keyIndex && k != keyLKGT {
			t.Fatalf("leftover key %s", k)
		}
	}
}

// TestGroupDataProvider.cpp:1014 TestIpk: the IPK epoch key of the spec example derives the
// spec's operational key with compressed fabric ID 87E1B004E235A130 (kCompressedFabricId1);
// no IPK set is ErrNoIPK.
func TestCHIPIpk(t *testing.T) {
	const cfid = 0x87E1B004E235A130
	k, err := OperationalGroupKey(vec(t, "kIpkEpochKeyFromSpec"), cfid)
	if err != nil || !bytes.Equal(k, vec(t, "kExpectedIpkFromSpec")) {
		t.Fatalf("operational IPK %x, %v", k, err)
	}
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	n := chipFabric(t, "Node01_01")
	n.IPK = nil
	f, err := tb.Add(n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.IPK(); !errors.Is(err, ErrNoIPK) {
		t.Fatalf("no IPK: %v", err)
	}
	if err := tb.SetIPK(1, []EpochKey{{StartTime: 1234, Key: vec(t, "kIpkEpochKeyFromSpec")}}); err != nil {
		t.Fatal(err)
	}
	want, _ := OperationalGroupKey(vec(t, "kIpkEpochKeyFromSpec"), f.CompressedID())
	if got, err := f.IPK(); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("IPK %x, %v", got, err)
	}
}

// TestCASESession.cpp:1504 DestinationIdTest: the spec 4.14.2.4 example, and another node ID
// gives another identifier.
func TestCHIPDestinationID(t *testing.T) {
	ipk, random, root := vec(t, "kIpkOperationalGroupKeyFromSpec"), vec(t, "kInitiatorRandomFromSpec"), vec(t, "kRootPubKeyFromSpec")
	const fabricID, nodeID = 0x2906C908D115D362, 0xCD5544AA7B13EF14
	want := vec(t, "kExpectedDestinationIdFromSpec")
	if got := DestinationID(ipk, random, root, fabricID, nodeID); !bytes.Equal(got, want) {
		t.Fatalf("destination ID %x", got)
	}
	if got := DestinationID(ipk, random, root, fabricID, nodeID+1); bytes.Equal(got, want) {
		t.Fatal("node ID not in the identifier")
	}
}

// TestFabricTable.cpp:2585 ShouldFailSetFabricIndexWithPendingFabric: while a fabric is
// pending, adding one at a requested index is refused.
func TestCHIPSetFabricIndexWithPendingFabric(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), testCertNotBefore)
	if _, err := tb.AddPending(chipFabric(t, "Node01_01")); err != nil {
		t.Fatal(err)
	}
	n := chipFabric(t, "Node02_01")
	n.Index = 1
	if _, err := tb.Add(n); !errors.Is(err, ErrPending) {
		t.Fatalf("index while pending: %v", err)
	}
}

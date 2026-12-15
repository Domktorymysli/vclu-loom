package fabric

// Rules and examples of the Matter Core Specification 1.6.1 (sections cited, vectors copied).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// The example root public key of 4.3.2.2 and 4.14.2.4.
var specRoot = unhex("044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641cb8254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa")

const specFabricID = 0x2906C908D115D362

// 4.3.2.2: the compressed fabric identifier example.
func TestSpecCompressedFabricID(t *testing.T) {
	if id, err := CompressedID(specRoot, specFabricID); err != nil || id != 0x87E1B004E235A130 {
		t.Fatalf("%X, %v", id, err)
	}
}

// 4.17.2: the operational group key example.
func TestSpecOperationalGroupKey(t *testing.T) {
	k, err := OperationalGroupKey(unhex("235bf7e62823d358dca4ba50b1535f4b"), 0x87E1B004E235A130)
	if err != nil || !bytes.Equal(k, unhex("a6f5306baf6d050af23ba4bd6b9dd960")) {
		t.Fatalf("%x, %v", k, err)
	}
	if _, err := OperationalGroupKey(make([]byte, 15), 1); err == nil {
		t.Fatal("short epoch key accepted")
	}
}

// 4.14.2.4: from the IPK epoch key through the operational IPK to the destination identifier.
func TestSpecDestinationIdentifierExample(t *testing.T) {
	cfid, _ := CompressedID(specRoot, specFabricID)
	ipk, err := OperationalGroupKey(unhex("4a71cdd7b2a3ca9024f96f3c96a19dee"), cfid)
	if err != nil || !bytes.Equal(ipk, unhex("9bc61cd9c62a2df6d64dfcaa9dc472d4")) {
		t.Fatalf("IPK %x, %v", ipk, err)
	}
	random := unhex("7e171231568dfa17206b3accf8faec2f4d21b580113196f47c7c4deb810a73dc")
	got := DestinationID(ipk, random, specRoot, specFabricID, 0xCD5544AA7B13EF14)
	if !bytes.Equal(got, unhex("dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53")) {
		t.Fatalf("destination %x", got)
	}
}

// 4.14.2.6.1: the initiator uses the key with the second newest EpochStartTime (table: 1 key
// index 0, 2 keys index 0, 3 keys index 1); the responder tries every key.
func TestSpecIPKSelection(t *testing.T) {
	for n, want := range map[int]int{1: 0, 2: 0, 3: 1} {
		if got := initiatorIPKIndex(n); got != want {
			t.Errorf("%d keys: index %d, want %d", n, got, want)
		}
	}
	tb := newTable(t, storage.NewMemory(), time.Time{})
	f, err := tb.Add(issue(t, newCA(t, true), 1111, 55))
	if err != nil {
		t.Fatal(err)
	}
	keys := []EpochKey{{StartTime: 2000, Key: bytes.Repeat([]byte{2}, 16)}, {StartTime: 0, Key: bytes.Repeat([]byte{0}, 16)},
		{StartTime: 1000, Key: bytes.Repeat([]byte{1}, 16)}}
	if err := tb.SetIPK(1, keys); err != nil {
		t.Fatal(err)
	}
	want, _ := OperationalGroupKey(keys[2].Key, f.CompressedID()) // start time 1000: second newest
	if got, _ := f.IPK(); !bytes.Equal(got, want) {
		t.Fatal("initiator IPK is not the second newest epoch key")
	}
	random := bytes.Repeat([]byte{7}, 32)
	for _, k := range keys {
		ipk, _ := OperationalGroupKey(k.Key, f.CompressedID())
		dest := DestinationID(ipk, random, f.RootPublicKey(), 1111, 55)
		if m, got := tb.MatchDestination(dest, random); m != f || !bytes.Equal(got, ipk) {
			t.Fatalf("epoch key %d not matched", k.StartTime)
		}
	}
	for _, bad := range [][]EpochKey{nil, make([]EpochKey, 4), {{Key: make([]byte, 15)}}} {
		if err := tb.SetIPK(1, bad); !errors.Is(err, ErrIPK) {
			t.Fatalf("bad IPK set accepted: %v", err)
		}
	}
}

// 4.14.2.3 Validate Sigma1 Destination ID: every fabric is tried; another node, fabric, root
// or random does not match.
func TestSpecMatchDestinationAllFabrics(t *testing.T) {
	tb := newTable(t, storage.NewMemory(), time.Time{})
	ca1, ca2 := newCA(t, true), newCA(t, false)
	if _, err := tb.Add(issue(t, ca1, 1, 10)); err != nil {
		t.Fatal(err)
	}
	f2, err := tb.Add(issue(t, ca2, 2, 20))
	if err != nil {
		t.Fatal(err)
	}
	ipk, _ := f2.IPK()
	random := bytes.Repeat([]byte{9}, 32)
	if m, _ := tb.MatchDestination(DestinationID(ipk, random, f2.RootPublicKey(), 2, 20), random); m != f2 {
		t.Fatal("second fabric not matched")
	}
	for _, d := range [][]byte{
		DestinationID(ipk, random, f2.RootPublicKey(), 2, 21),
		DestinationID(ipk, random, f2.RootPublicKey(), 3, 20),
		DestinationID(ipk, random, tb.Get(1).RootPublicKey(), 2, 20),
		DestinationID(ipk, bytes.Repeat([]byte{8}, 32), f2.RootPublicKey(), 2, 20),
	} {
		if m, _ := tb.MatchDestination(d, random); m != nil {
			t.Fatal("wrong destination matched")
		}
	}
}

// 3.5.6 and 3.5.6.1: with a trusted time both validity bounds apply; without one Last Known
// Good Time is the current time for expiry only.
func TestSpecValidityPolicy(t *testing.T) {
	ca, err := testca.New(1, true, 0, 100_000_000, 200_000_000) // 2003-03-03 .. 2006-05-03
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := ca.Issue(1, 1)
	n := NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key}
	for _, c := range []struct {
		name   string
		build  uint32
		now    uint32 // 0: no trusted time
		expiry bool
	}{
		{"LKGT before not-before", 50_000_000, 0, false},
		{"LKGT inside", 150_000_000, 0, false},
		{"LKGT after not-after", 250_000_000, 0, true},
		{"trusted time inside", 0, 150_000_000, false},
		{"trusted time before not-before", 0, 50_000_000, true},
		{"trusted time after not-after", 0, 250_000_000, true},
	} {
		cfg := Config{Store: storage.NewMemory()}
		if c.build != 0 {
			cfg.BuildTime = cert.EpochTime(c.build)
		}
		if c.now != 0 {
			cfg.Now = func() (time.Time, bool) { return cert.EpochTime(c.now), true }
		}
		tb, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tb.Add(n)
		if rejected := errors.Is(err, cert.ErrExpired) || errors.Is(err, cert.ErrNotYetValid); rejected != c.expiry || (err != nil && !rejected) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// 7.5.2: fabric indices 1..254 are allocated after the last one used, wrapping, skipping used
// ones; a full table is ErrFull.
func TestSpecIndexAllocation(t *testing.T) {
	tb, err := New(Config{Store: storage.NewMemory(), MaxFabrics: 3})
	if err != nil {
		t.Fatal(err)
	}
	ca := newCA(t, false)
	add := func(fabricID uint64) uint8 {
		f, err := tb.Add(issue(t, ca, fabricID, 1))
		if err != nil {
			t.Fatal(err)
		}
		return f.Index()
	}
	if add(1) != 1 || add(2) != 2 {
		t.Fatal("first indices")
	}
	if err := tb.Remove(1); err != nil {
		t.Fatal(err)
	}
	if add(3) != 3 || add(4) != 4 {
		t.Fatal("index after a removal reused too early")
	}
	if _, err := tb.Add(issue(t, ca, 5, 1)); !errors.Is(err, ErrFull) {
		t.Fatalf("full table: %v", err)
	}
	tb.next = MaxIndex
	if err := tb.Remove(2); err != nil {
		t.Fatal(err)
	}
	if add(6) != MaxIndex {
		t.Fatal("254")
	}
	if err := tb.Remove(3); err != nil {
		t.Fatal(err)
	}
	if add(7) != 1 {
		t.Fatal("wrap to 1")
	}
}

// The operational key must belong to the NOC; the key file is the 32-byte scalar and the
// record survives a reload (design decision 6).
func TestSpecKeyMatchesNOC(t *testing.T) {
	ca := newCA(t, true)
	a, b := issue(t, ca, 1, 1), issue(t, ca, 1, 2)
	a.Key = b.Key
	tb := newTable(t, storage.NewMemory(), time.Time{})
	if _, err := tb.Add(a); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("foreign key: %v", err)
	}
	a.Key = nil
	if _, err := tb.Add(a); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("no key: %v", err)
	}
}

// Leftover files of an index the index record does not list (a crash during Add) are ignored
// and overwritten (CHIP's commit marker, TestFabricTable.cpp:2998, in spirit).
func TestSpecIndexIsCommitMarker(t *testing.T) {
	s := storage.NewMemory()
	_ = s.Set(fabricKey(1, "noc"), []byte("partial"))
	tb := newTable(t, s, time.Time{})
	if tb.Len() != 0 {
		t.Fatal("leftover loaded")
	}
	if _, err := tb.Add(issue(t, newCA(t, true), 1, 1)); err != nil {
		t.Fatal(err)
	}
	if newTable(t, s, time.Time{}).Len() != 1 {
		t.Fatal("not persisted")
	}
	_ = s.Set(fabricKey(1, "key"), make([]byte, 32))
	if _, err := New(Config{Store: s}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt key: %v", err)
	}
}

// 3.5.6.1 with the AddNOC fail-safe (11.10.7.2): a pending fabric is usable but persists
// nothing and does not move Last Known Good Time; Revert leaves the table and the time as
// before, so an aborted AddNOC with a far-future not-before cannot lock other fabrics out.
// Commit persists it and only then raises the time.
func TestSpecPendingFabricLKGT(t *testing.T) {
	build := cert.EpochTime(700_000_000)
	s := storage.NewMemory()
	tb := newTable(t, s, build)
	other, err := tb.Add(issue(t, newCA(t, true), 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	before := tb.LastKnownGood()
	future, err := testca.New(7, true, 0, 1_500_000_000, 0) // not-before 2047
	if err != nil {
		t.Fatal(err)
	}
	var removed []uint8
	tb.OnRemove(func(f *Fabric) { removed = append(removed, f.Index()) })
	n := issue(t, future, 2, 2)
	f, err := tb.AddPending(n)
	if err != nil {
		t.Fatal(err)
	}
	if tb.Pending() != f || !tb.LastKnownGood().Equal(before) {
		t.Fatalf("pending: LKGT %v, want %v", tb.LastKnownGood(), before)
	}
	ipk, _ := f.IPK()
	random := bytes.Repeat([]byte{1}, 32)
	if m, _ := tb.MatchDestination(DestinationID(ipk, random, f.RootPublicKey(), 2, 2), random); m != f {
		t.Fatal("pending fabric not usable for CASE")
	}
	if _, err := tb.AddPending(issue(t, newCA(t, false), 3, 3)); !errors.Is(err, ErrPending) {
		t.Fatalf("second pending: %v", err)
	}
	if got := newTable(t, s, build); got.Len() != 1 {
		t.Fatalf("pending fabric persisted: %d", got.Len())
	}
	tb.Revert()
	if tb.Len() != 1 || tb.Pending() != nil || !tb.LastKnownGood().Equal(before) || !slices.Equal(removed, []uint8{2}) {
		t.Fatalf("after revert: %d fabrics, LKGT %v, removed %v", tb.Len(), tb.LastKnownGood(), removed)
	}
	if got := newTable(t, s, build); got.Len() != 1 || !got.LastKnownGood().Equal(before) {
		t.Fatal("revert not persisted")
	}
	if err := tb.Commit(); !errors.Is(err, ErrNoPending) {
		t.Fatalf("commit without pending: %v", err)
	}
	if _, err := tb.AddPending(n); err != nil {
		t.Fatal(err)
	}
	if err := tb.Commit(); err != nil {
		t.Fatal(err)
	}
	if want := cert.EpochTime(1_500_000_000); !tb.LastKnownGood().Equal(want) || !newTable(t, s, build).LastKnownGood().Equal(want) {
		t.Fatalf("committed LKGT %v", tb.LastKnownGood())
	}
	if err := tb.Remove(other.Index()); err != nil || !slices.Equal(removed, []uint8{2, 1}) {
		t.Fatalf("Remove hook: %v %v", err, removed)
	}
}

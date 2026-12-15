package securechannel

// Ports of TestDefaultSessionResumptionStorage.cpp and TestSimpleSessionResumptionStorage.cpp
// at 3e201930b3019c69194a6cc46f3505584dffdde0. CHIP_CONFIG_CASE_SESSION_RESUME_CACHE_SIZE is
// DefaultResumptionRecords (48).

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func randomRecord(t *testing.T, i int, fabric uint8, node uint64) ResumptionRecord {
	t.Helper()
	id, _ := mcrypto.DRBG(16)
	id[0] = byte(i) // unique, as the tests set the first byte to the index
	secret, _ := mcrypto.DRBG(32)
	return ResumptionRecord{FabricIndex: fabric, PeerNodeID: node, ResumptionID: id, SharedSecret: secret,
		PeerCATs: []uint32{rand.Uint32(), rand.Uint32(), rand.Uint32()}, RootPublicKey: testRoot, FabricID: uint64(fabric) << 8}
}

var testRoot = bytes.Repeat([]byte{4}, 65)

func sameRecord(a, b ResumptionRecord) bool {
	return a.FabricIndex == b.FabricIndex && a.FabricID == b.FabricID && bytes.Equal(a.RootPublicKey, b.RootPublicKey) && a.PeerNodeID == b.PeerNodeID && bytes.Equal(a.ResumptionID, b.ResumptionID) &&
		bytes.Equal(a.SharedSecret, b.SharedSecret) && slices.Equal(a.PeerCATs, b.PeerCATs)
}

func findBoth(t *testing.T, s ResumptionStore, want ResumptionRecord) {
	t.Helper()
	if got, err := s.FindByPeer(want.FabricIndex, want.PeerNodeID); err != nil || !sameRecord(got, want) {
		t.Fatalf("FindByPeer %d/%X: %v", want.FabricIndex, want.PeerNodeID, err)
	}
	if got, err := s.FindByID(want.ResumptionID); err != nil || !sameRecord(got, want) {
		t.Fatalf("FindByID %x: %v", want.ResumptionID, err)
	}
}

// TestDefaultSessionResumptionStorage.cpp:29 TestSave: a full cache, one more evicts the first.
func TestCHIPResumptionSave(t *testing.T) {
	s := NewStoreResumption(storage.NewMemory(), 0)
	vectors := make([]ResumptionRecord, DefaultResumptionRecords+1)
	for i := range vectors {
		vectors[i] = randomRecord(t, i, uint8(i+1), uint64(i+1))
	}
	for _, v := range vectors[:DefaultResumptionRecords] {
		if err := s.Save(v); err != nil {
			t.Fatal(err)
		}
	}
	last := vectors[len(vectors)-1]
	if err := s.Save(last); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindByPeer(vectors[0].FabricIndex, vectors[0].PeerNodeID); !errors.Is(err, ErrNoResumption) {
		t.Fatalf("oldest not evicted: %v", err)
	}
	vectors[0] = last
	for _, v := range vectors {
		findBoth(t, s, v)
	}
}

// :109 TestInPlaceSave: three peers saved over and over keep one record each, the last one;
// DeleteAll of their fabrics leaves no state and no link.
func TestCHIPResumptionInPlaceSave(t *testing.T) {
	mem := storage.NewMemory()
	s := NewStoreResumption(mem, 0)
	nodes := [3]peerKey{{1, rand.Uint64N(0xFFFFFFEFFFFFFFFF) + 1}, {2, rand.Uint64N(0xFFFFFFEFFFFFFFFF) + 1}, {3, rand.Uint64N(0xFFFFFFEFFFFFFFFF) + 1}}
	vectors := make([]ResumptionRecord, DefaultResumptionRecords+10)
	for i := range vectors {
		n := nodes[i%3]
		vectors[i] = randomRecord(t, i, n.fabric, n.node)
	}
	for _, v := range vectors[:3] {
		if err := s.Save(v); err != nil {
			t.Fatal(err)
		}
		findBoth(t, s, v)
	}
	for _, v := range vectors {
		if err := s.Save(v); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range vectors[len(vectors)-3:] {
		findBoth(t, s, v)
	}
	for _, n := range nodes {
		if err := s.DeleteFabric(n.fabric); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range vectors {
		if _, err := s.FindByPeer(v.FabricIndex, v.PeerNodeID); err == nil {
			t.Fatal("record left")
		}
		if _, err := s.FindByID(v.ResumptionID); err == nil {
			t.Fatal("link left")
		}
		if _, err := mem.Get(linkKey(v.ResumptionID)); !errors.Is(err, storage.ErrNotFound) {
			t.Fatal("link key left in storage")
		}
	}
	for _, n := range nodes {
		if _, err := mem.Get(stateKey(n)); !errors.Is(err, storage.ErrNotFound) {
			t.Fatal("state key left in storage")
		}
	}
}

// :255 TestDelete: each deleted peer is gone by peer and by ID, and from storage.
func TestCHIPResumptionDelete(t *testing.T) {
	mem := storage.NewMemory()
	s := NewStoreResumption(mem, 0)
	secret, _ := mcrypto.DRBG(32)
	vectors := make([]ResumptionRecord, DefaultResumptionRecords)
	for i := range vectors {
		vectors[i] = randomRecord(t, i, uint8(i+1), uint64(i+1))
		vectors[i].SharedSecret, vectors[i].PeerCATs = secret, nil
		if err := s.Save(vectors[i]); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range vectors {
		if err := s.Delete(v.FabricIndex, v.PeerNodeID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.FindByPeer(v.FabricIndex, v.PeerNodeID); err == nil {
			t.Fatal("found by peer after Delete")
		}
		if _, err := s.FindByID(v.ResumptionID); err == nil {
			t.Fatal("found by ID after Delete")
		}
	}
	for _, v := range vectors {
		if _, err := mem.Get(stateKey(peerKey{v.FabricIndex, v.PeerNodeID})); !errors.Is(err, storage.ErrNotFound) {
			t.Fatal("state left")
		}
		if _, err := mem.Get(linkKey(v.ResumptionID)); !errors.Is(err, storage.ErrNotFound) {
			t.Fatal("link left")
		}
	}
}

// :315 TestDeleteAll: three peers per fabric; deleting a fabric removes exactly its peers.
func TestCHIPResumptionDeleteAll(t *testing.T) {
	mem := storage.NewMemory()
	s := NewStoreResumption(mem, 0)
	var all [][]ResumptionRecord
	for f := range DefaultResumptionRecords / 3 {
		var recs []ResumptionRecord
		for j := range 3 {
			r := randomRecord(t, f*3+j, uint8(f+1), uint64(j))
			if err := s.Save(r); err != nil {
				t.Fatal(err)
			}
			recs = append(recs, r)
		}
		all = append(all, recs)
	}
	for f, recs := range all {
		for _, r := range recs {
			findBoth(t, s, r)
		}
		if err := s.DeleteFabric(uint8(f + 1)); err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if _, err := s.FindByPeer(r.FabricIndex, r.PeerNodeID); err == nil {
				t.Fatal("record of a deleted fabric")
			}
			if _, err := mem.Get(linkKey(r.ResumptionID)); !errors.Is(err, storage.ErrNotFound) {
				t.Fatal("link left")
			}
		}
	}
}

// failingStore fails writes to the index (CHIP's poison key) or drops them silently.
type failingStore struct {
	storage.Store
	failIndex, dropIndex bool
}

func (f *failingStore) Set(k string, v []byte) error {
	if k == keyResumptionIndex {
		if f.failIndex {
			return errSendForTest
		}
		if f.dropIndex {
			return nil
		}
	}
	return f.Store.Set(k, v)
}

func fillCache(t *testing.T, s *StoreResumption, secret []byte) []ResumptionRecord {
	t.Helper()
	recs := make([]ResumptionRecord, DefaultResumptionRecords+2)
	for i := range recs {
		id := bytes.Repeat([]byte{0xA5}, 16)
		id[0], id[1] = byte(i), byte(i>>8)
		recs[i] = ResumptionRecord{FabricIndex: 1, PeerNodeID: 0x1000 + uint64(i), ResumptionID: id, SharedSecret: secret, RootPublicKey: testRoot}
	}
	for _, r := range recs[:DefaultResumptionRecords] {
		if err := s.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	if idx, _ := s.loadIndex(); len(idx) != DefaultResumptionRecords {
		t.Fatalf("index %d", len(idx))
	}
	return recs
}

// :450 TestSaveIntoFullCacheWhenEvictionIndexWriteFails: the save fails, the index keeps its
// size, the new peer is not found; a later save works and the oldest peer is gone.
func TestCHIPResumptionEvictionIndexWriteFails(t *testing.T) {
	fs := &failingStore{Store: storage.NewMemory()}
	s := NewStoreResumption(fs, 0)
	secret, _ := mcrypto.DRBG(32)
	recs := fillCache(t, s, secret)
	fs.failIndex = true
	if err := s.Save(recs[DefaultResumptionRecords]); err == nil {
		t.Fatal("save succeeded")
	}
	fs.failIndex = false
	if idx, _ := s.loadIndex(); len(idx) != DefaultResumptionRecords {
		t.Fatalf("index %d", len(idx))
	}
	if _, err := s.FindByID(recs[DefaultResumptionRecords].ResumptionID); err == nil {
		t.Fatal("new peer found by ID")
	}
	if _, err := s.FindByPeer(1, recs[DefaultResumptionRecords].PeerNodeID); err == nil {
		t.Fatal("new peer found")
	}
	later := recs[DefaultResumptionRecords+1]
	if err := s.Save(later); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FindByID(later.ResumptionID); err != nil || got.PeerNodeID != later.PeerNodeID {
		t.Fatalf("later save: %v", err)
	}
	if _, err := s.FindByPeer(1, recs[0].PeerNodeID); err == nil {
		t.Fatal("oldest peer kept")
	}
}

// :488 TestSaveIntoFullCacheWhenEvictionDoesNotShrinkIndex: an index write that is lost makes
// the save fail instead of growing past the limit.
func TestCHIPResumptionEvictionDoesNotShrinkIndex(t *testing.T) {
	fs := &failingStore{Store: storage.NewMemory()}
	s := NewStoreResumption(fs, 0)
	recs := fillCache(t, s, make([]byte, 32))
	fs.dropIndex = true
	if err := s.Save(recs[DefaultResumptionRecords]); err == nil {
		t.Fatal("save succeeded")
	}
	fs.dropIndex = false
	if idx, _ := s.loadIndex(); len(idx) != DefaultResumptionRecords {
		t.Fatalf("index %d", len(idx))
	}
	if _, err := s.FindByID(recs[DefaultResumptionRecords].ResumptionID); err == nil {
		t.Fatal("new peer found by ID")
	}
	if _, err := s.FindByPeer(1, recs[DefaultResumptionRecords].PeerNodeID); err == nil {
		t.Fatal("new peer found")
	}
}

// TestSimpleSessionResumptionStorage.cpp:30 TestLink, :50 TestState, :82 TestIndex: the
// three records save, load and delete.
func TestCHIPSimpleResumptionRecords(t *testing.T) {
	s := NewStoreResumption(storage.NewMemory(), 0)
	id, _ := mcrypto.DRBG(16)
	n1, n2 := peerKey{10, 12344321}, peerKey{14, 11223344}
	if err := s.saveLink(id, n1); err != nil {
		t.Fatal(err)
	}
	if p, err := s.loadLink(id); err != nil || p != n1 {
		t.Fatalf("link %v %v", p, err)
	}
	if err := s.deleteLink(id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadLink(id); !errors.Is(err, ErrNoResumption) {
		t.Fatalf("deleted link: %v", err)
	}

	secret, _ := mcrypto.DRBG(32)
	rec := ResumptionRecord{FabricIndex: n1.fabric, PeerNodeID: n1.node, ResumptionID: id, SharedSecret: secret, RootPublicKey: testRoot, FabricID: 7}
	if err := s.saveState(n1, rec); err != nil {
		t.Fatal(err)
	}
	if got, err := s.loadState(n1); err != nil || !sameRecord(got, rec) {
		t.Fatalf("state %v", err)
	}
	if err := s.deleteState(n1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadState(n1); !errors.Is(err, ErrNoResumption) {
		t.Fatalf("deleted state: %v", err)
	}

	if idx, err := s.loadIndex(); err != nil || len(idx) != 0 {
		t.Fatalf("empty index %v %v", idx, err)
	}
	if err := s.saveIndex(nil); err != nil {
		t.Fatal(err)
	}
	if idx, err := s.loadIndex(); err != nil || len(idx) != 0 {
		t.Fatalf("saved empty index %v %v", idx, err)
	}
	if err := s.saveIndex([]peerKey{n1, n2}); err != nil {
		t.Fatal(err)
	}
	if idx, err := s.loadIndex(); err != nil || !slices.Equal(idx, []peerKey{n1, n2}) {
		t.Fatalf("index %v %v", idx, err)
	}
}

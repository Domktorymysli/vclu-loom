package im_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Ports of connectedhomeip src/app/tests/TestEventLogging.cpp and
// TestEventLoggingNoUTCTime.cpp at 3e201930.

// Constants of TestEventLogging.cpp:47-51.
const (
	kLivenessClusterID   = 0x00000022
	kLivenessChangeEvent = 1
	kTestEndpointID1     = 2
	kTestEndpointID2     = 3
)

// livenessEvent is TestEventGenerator (:153): a structure with DeviceStatus at context tag 1.
type livenessEvent struct{ status int32 }

func (e *livenessEvent) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	w.Int(tlv.Context(1), int64(e.status))
	w.End()
	return w.Err()
}

func newEventStore(t *testing.T, size int, utc bool) *im.EventStore {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	cfg := im.EventStoreConfig{Clock: c, Sizes: [3]int{size, size, size}}
	if utc {
		cfg.UTC = func() (time.Time, bool) { return c.Now(), true }
	}
	s, err := im.NewEventStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func logLiveness(t *testing.T, s *im.EventStore, ep uint16, p im.Priority, status int32) uint64 {
	t.Helper()
	n, err := s.Log(im.ConcreteEventPath{Endpoint: ep, Cluster: kLivenessClusterID, Event: kLivenessChangeEvent}, p, 0, &livenessEvent{status})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// eventSize is the encoded EventReportIB of one liveness event, as CheckLogReadOut (:122) measures it.
func eventSize(t *testing.T, utc bool) int {
	s := newEventStore(t, 1000, utc)
	logLiveness(t, s, kTestEndpointID1, im.PriorityInfo, 0)
	rs := s.Since(0, nil)
	b, err := im.EncodeEventRecord(rs[0])
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

func checkLogState(t *testing.T, s *im.EventStore, p im.Priority, lo, hi int) {
	t.Helper()
	if n := s.Count(p); n < lo || n > hi {
		t.Errorf("priority %d: %d events, want %d..%d", p, n, lo, hi)
	}
}

// checkLogReadOut is CheckLogReadOut (:122): FetchEventsSince over a path list.
func checkLogReadOut(t *testing.T, s *im.EventStore, start uint64, want int, paths ...im.EventPath) {
	t.Helper()
	got := s.Since(start, func(r *im.EventRecord) bool {
		for _, p := range paths {
			if p.Covers(r.Path) {
				return true
			}
		}
		return false
	})
	if len(got) != want {
		t.Errorf("since %d over %d paths: %d events, want %d", start, len(paths), len(got), want)
	}
	for i := 1; i < len(got); i++ {
		if got[i].Number <= got[i-1].Number {
			t.Errorf("events out of order: %d after %d", got[i].Number, got[i-1].Number)
		}
	}
}

func TestCHIPEventLogging(t *testing.T) {
	for _, v := range []struct {
		name string
		utc  bool
		// lo, hi bound the Debug buffer count once full; disc the counts in the discard test.
		lo, hi, disc int
	}{
		// TestEventLogging.cpp:53-55: 120-byte buffers, UTC timestamps; :139-147 require that they
		// hold three events and not four. Our liveness event is 39 bytes, so the same holds.
		{"TestEventLogging", true, 3, 3, 3},
		// TestEventLoggingNoUTCTime.cpp:52-54: 128-byte buffers, System Time; the counts allow 3 or 4
		// (:240), the discard test expects 4 (:322). Our event is 32 bytes: four fit exactly.
		{"TestEventLoggingNoUTCTime", false, 3, 4, 4},
	} {
		t.Run(v.name, func(t *testing.T) {
			size := 128
			if v.utc {
				size = 120
				if es := eventSize(t, true); size < 3*es || size >= 4*es {
					t.Fatalf("precondition of :139-147: event %d bytes, buffer %d", es, size)
				}
			}

			// TestCheckLogEventWithEvictToNextBuffer (TestEventLogging.cpp:179, NoUTCTime :213)
			s := newEventStore(t, size, v.utc)
			var ids []uint64
			for i, want := range []int{1, 2, 3} {
				ids = append(ids, logLiveness(t, s, kTestEndpointID1, im.PriorityInfo, int32(i%2)))
				checkLogState(t, s, im.PriorityDebug, want, want)
				checkLogState(t, s, im.PriorityInfo, want, want)
			}
			// Info events move on to the Info buffer once the Debug buffer is full.
			for i, want := range []int{4, 5, 6} {
				ids = append(ids, logLiveness(t, s, kTestEndpointID2, im.PriorityInfo, int32((i+1)%2)))
				checkLogState(t, s, im.PriorityInfo, want, want)
				checkLogState(t, s, im.PriorityDebug, v.lo, v.hi)
			}
			for i := 1; i < len(ids); i++ {
				if ids[i] != ids[i-1]+1 {
					t.Fatalf("event numbers %v", ids)
				}
			}
			p1 := im.EventPath{Endpoint: dm.Some[uint16](kTestEndpointID1), Cluster: dm.Some[uint32](kLivenessClusterID)}
			p2 := im.EventPath{Endpoint: dm.Some[uint16](kTestEndpointID2), Cluster: dm.Some[uint32](kLivenessClusterID),
				Event: dm.Some[uint32](kLivenessChangeEvent)}
			checkLogReadOut(t, s, 0, 3, p1)
			checkLogReadOut(t, s, 1, 2, p1)
			checkLogReadOut(t, s, 2, 1, p1)
			checkLogReadOut(t, s, 3, 3, p2)
			checkLogReadOut(t, s, 4, 2, p2)
			checkLogReadOut(t, s, 5, 1, p2)
			checkLogReadOut(t, s, 0, 6, p1, p2)
			checkLogReadOut(t, s, 0, 6, im.EventPath{})     // a wildcard path (:244)
			checkLogReadOut(t, s, 0, 6, p1, im.EventPath{}) // :249

			// TestCheckLogEventWithDiscardLowEvent (TestEventLogging.cpp:255, NoUTCTime :296)
			s = newEventStore(t, size, v.utc)
			checkLogState(t, s, im.PriorityDebug, 0, 0)
			for i := range 6 {
				logLiveness(t, s, kTestEndpointID1, im.PriorityDebug, int32(i%2))
				// Debug events only live in the Debug buffer: past it the oldest is dropped.
				want := min(i+1, v.disc)
				checkLogState(t, s, im.PriorityDebug, want, want)
				checkLogState(t, s, im.PriorityInfo, want, want)
			}
		})
	}
}

// Event numbers keep growing across restarts (7.14.1.1); the store keeps the
// number EventNumberEpoch ahead, as the strategy the section describes.
func TestSpecEventNumberAcrossRestart(t *testing.T) {
	st := storage.NewMemory()
	c := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	open := func() *im.EventStore {
		s, err := im.NewEventStore(im.EventStoreConfig{Clock: c, Store: st})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	var last uint64
	for range 3 {
		last = logLiveness(t, s, 1, im.PriorityCritical, 0)
	}
	if last != 2 {
		t.Fatalf("first boot: last event %d", last)
	}
	s = open() // restart
	if n := logLiveness(t, s, 1, im.PriorityCritical, 0); n <= last {
		t.Fatalf("after restart: event %d, before %d", n, last)
	}
	// Past the reserved epoch the store writes the next one before using it.
	for range im.EventNumberEpoch {
		last = logLiveness(t, s, 1, im.PriorityDebug, 0)
	}
	s = open()
	if n := logLiveness(t, s, 1, im.PriorityCritical, 0); n <= last {
		t.Fatalf("after second restart: event %d, before %d", n, last)
	}
	// A store that cannot keep the number refuses to log.
	if _, err := im.NewEventStore(im.EventStoreConfig{Clock: c, Store: failingStore{st}}); err == nil {
		t.Fatal("NewEventStore without a writable store")
	}
}

type failingStore struct{ storage.Store }

func (failingStore) Set(string, []byte) error { return storage.ErrKey }

// Timestamps (7.14.1.2): System Time in ms since start without UTC, POSIX ms with it.
func TestSpecEventTimestamps(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	s, _ := im.NewEventStore(im.EventStoreConfig{Clock: c})
	c.Advance(1500 * time.Millisecond)
	logLiveness(t, s, 1, im.PriorityInfo, 0)
	if r := s.Since(0, nil)[0]; r.HasEpoch || r.System != 1500 {
		t.Fatalf("system timestamp %+v", r)
	}
	s, _ = im.NewEventStore(im.EventStoreConfig{Clock: c, UTC: func() (time.Time, bool) { return c.Now(), true }})
	logLiveness(t, s, 1, im.PriorityInfo, 0)
	if r := s.Since(0, nil)[0]; !r.HasEpoch || r.Epoch != uint64(c.Now().UnixMilli()) {
		t.Fatalf("epoch timestamp %+v", r)
	}
	// An event larger than a buffer is refused, not half stored.
	big := &rawEvent{make([]byte, 600)}
	if _, err := s.Log(im.ConcreteEventPath{Endpoint: 1, Cluster: 6}, im.PriorityDebug, 0, big); err == nil {
		t.Fatal("600-byte event in a 512-byte debug buffer")
	}
}

type rawEvent struct{ b []byte }

func (e *rawEvent) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	w.OctetString(tlv.Context(0), e.b)
	w.End()
	return w.Err()
}

// Port of connectedhomeip src/app/tests/TestEventPathParams.cpp at 3e201930.
func TestCHIPEventPathParams(t *testing.T) {
	// SamePath (:42), DifferentEndpointId (:49), DifferentClusterId (:56), DifferentEventId (:63)
	base := im.ConcreteEventPath{Endpoint: 2, Cluster: 3, Event: 4}
	for _, c := range []struct {
		other im.ConcreteEventPath
		same  bool
	}{
		{im.ConcreteEventPath{2, 3, 4}, true}, {im.ConcreteEventPath{6, 3, 4}, false},
		{im.ConcreteEventPath{2, 6, 4}, false}, {im.ConcreteEventPath{2, 3, 6}, false},
	} {
		if (base == c.other) != c.same {
			t.Errorf("%v == %v", base, c.other)
		}
	}
	// validEventpaths (:71-89)
	ep1, ev1, cl1 := uint16(kMockEndpoint1), mockEventID(1), mockClusterID(1)
	valid := []im.EventPath{
		{},
		{Cluster: dm.Some(cl1)},
		{Cluster: dm.Some(cl1), Event: dm.Some(ev1)},
		{Endpoint: dm.Some(ep1)},
		{Endpoint: dm.Some(ep1), Cluster: dm.Some(cl1)},
		{Endpoint: dm.Some(ep1), Cluster: dm.Some(cl1), Event: dm.Some(ev1)},
	}
	for _, c := range []struct {
		line int
		path im.ConcreteEventPath
		want [6]bool
	}{
		{91, im.ConcreteEventPath{ep1, cl1, ev1}, [6]bool{true, true, true, true, true, true}},                // ConcreteEventPathSameEventId
		{100, im.ConcreteEventPath{kMockEndpoint2, cl1, ev1}, [6]bool{true, true, true, false, false, false}}, // ...DifferentEndpointId
		{111, im.ConcreteEventPath{ep1, mockClusterID(2), ev1}, [6]bool{true, false, false, true, false, false}},
		{122, im.ConcreteEventPath{ep1, cl1, mockEventID(2)}, [6]bool{true, true, false, true, true, false}},
	} {
		for i, p := range valid {
			if !im.ValidEventPath(p) {
				t.Errorf(":%d path %d not valid", c.line, i)
			}
			if p.Covers(c.path) != c.want[i] {
				t.Errorf(":%d path %d covers %v: %v", c.line, i, c.path, !c.want[i])
			}
		}
	}
	if im.ValidEventPath(im.EventPath{Event: dm.Some(ev1)}) {
		t.Error("an event without a cluster is valid")
	}
}

// mockEventID is MockEventId of connectedhomeip src/app/util/mock/Constants.h.
func mockEventID(id uint16) uint32 { return 0xFFF1_0000 | uint32(id) }

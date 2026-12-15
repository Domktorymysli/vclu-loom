package im

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Priority is an event record's priority (7.14.1.3, 7.19.2.x priority).
type Priority uint8

const (
	PriorityDebug    Priority = 0
	PriorityInfo     Priority = 1
	PriorityCritical Priority = 2
)

// EventInfo describes a cluster event (7.14): its read privilege and fabric sensitivity.
type EventInfo struct {
	ID              uint32
	Read            access.Privilege // 0 is View
	FabricSensitive bool             // 7.14.4
}

func (c *ClusterInfo) event(id uint32) (EventInfo, bool) {
	for _, e := range c.Events {
		if e.ID == id {
			if e.Read == 0 {
				e.Read = access.View
			}
			return e, true
		}
	}
	return EventInfo{}, false
}

// ConcreteEventPath is the path of an event record.
type ConcreteEventPath struct {
	Endpoint uint16
	Cluster  uint32
	Event    uint32
}

func (p ConcreteEventPath) ib() EventPath {
	return EventPath{Endpoint: some(p.Endpoint), Cluster: some(p.Cluster), Event: some(p.Event)}
}

// Covers reports whether request path p includes c (CHIP EventPathParams::IsEventPathSupersetOf).
func (p EventPath) Covers(c ConcreteEventPath) bool {
	if e, ok := p.Endpoint.Get(); ok && e != c.Endpoint {
		return false
	}
	if cl, ok := p.Cluster.Get(); ok && cl != c.Cluster {
		return false
	}
	if ev, ok := p.Event.Get(); ok && ev != c.Event {
		return false
	}
	return true
}

// ValidEventPath applies Valid Event Paths (8.9.3): a specific event needs a specific cluster.
func ValidEventPath(p EventPath) bool { return p.Cluster.Present() || !p.Event.Present() }

// EventRecord is one logged event (7.14.1).
type EventRecord struct {
	Path     ConcreteEventPath
	Number   uint64
	Priority Priority
	// Epoch is POSIX time in ms when the store has UTC time, else System is ms since the store started.
	Epoch, System uint64
	HasEpoch      bool
	Fabric        uint8  // the associated fabric of a fabric-sensitive event, 0 for none (7.14.4)
	Data          []byte // anonymous-tag TLV structure
	size          int
}

func (r *EventRecord) data() EventData {
	d := EventData{Path: r.Path.ib(), EventNumber: r.Number, Priority: uint8(r.Priority), Data: r.Data}
	if r.HasEpoch {
		d.EpochTimestamp = some(r.Epoch)
	} else {
		d.SystemTimestamp = some(r.System)
	}
	return d
}

func (r *EventRecord) encode() ([]byte, error) {
	d := r.data()
	w := tlv.NewWriter()
	if err := (EventReport{Data: &d}).Encode(w, tlv.Anonymous()); err != nil {
		return nil, err
	}
	return w.Bytes()
}

// Default buffer sizes per priority, as CHIP's CHIP_DEVICE_CONFIG_EVENT_LOGGING_{DEBUG,INFO,CRIT}_BUFFER_SIZE.
var DefaultEventBufferSizes = [3]int{512, 512, 1024}

// EventNumberEpoch is how far ahead the stored event number runs (7.14.1.1, the example
// strategy; CHIP_DEVICE_CONFIG_EVENT_ID_COUNTER_EPOCH).
const EventNumberEpoch = 0x10000

const eventNumberKey = "im-event-number"

// MaxEventSize bounds one encoded event report, so it fits a subscription report with its framing.
const MaxEventSize = maxReportIB

// ErrEventTooLarge is returned by Log for an event larger than MaxEventSize or a buffer.
var ErrEventTooLarge = errors.New("im: event too large")

// EventStoreConfig configures an EventStore.
type EventStoreConfig struct {
	Clock clock.Clock
	// Store keeps the event number across restarts; nil starts at 0 each time.
	Store storage.Store
	// Sizes are the byte budgets of the DEBUG, INFO and CRITICAL buffers; zeros take the defaults.
	Sizes [3]int
	// UTC returns trusted POSIX time when there is one; nil or false timestamps with System Time.
	UTC func() (time.Time, bool)
}

// EventStore buffers event records by priority (7.14.2) and numbers them (7.14.1.1).
// Like CHIP's EventManagement, new records enter the DEBUG buffer; a record evicted
// from a buffer moves to the next one if its priority is higher, else it is dropped.
type EventStore struct {
	cfg      EventStoreConfig
	start    time.Time
	next     uint64
	reserved uint64
	levels   [3][]*EventRecord
	used     [3]int
	// onLog is told about each new record (the report engine).
	onLog func(*EventRecord)
}

// NewEventStore loads the event number and reserves the next epoch in cfg.Store.
func NewEventStore(cfg EventStoreConfig) (*EventStore, error) {
	if cfg.Clock == nil {
		return nil, errors.New("im: EventStore needs a Clock")
	}
	for i := range cfg.Sizes {
		if cfg.Sizes[i] == 0 {
			cfg.Sizes[i] = DefaultEventBufferSizes[i]
		}
	}
	s := &EventStore{cfg: cfg, start: cfg.Clock.Now()}
	if cfg.Store != nil {
		b, err := cfg.Store.Get(eventNumberKey)
		switch {
		case err == nil && len(b) == 8:
			s.next = binary.LittleEndian.Uint64(b)
		case err == nil:
			return nil, fmt.Errorf("im: stored event number has %d bytes", len(b))
		case !errors.Is(err, storage.ErrNotFound):
			return nil, err
		}
	}
	if err := s.reserve(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *EventStore) reserve() error {
	r := s.next + EventNumberEpoch
	if s.cfg.Store != nil {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], r)
		if err := s.cfg.Store.Set(eventNumberKey, b[:]); err != nil {
			return err
		}
	}
	s.reserved = r
	return nil
}

// Log records an event with the fields in data (nil: an empty structure) and returns its number.
// fabric associates a fabric-sensitive event with a fabric (7.14.4), 0 for none.
func (s *EventStore) Log(path ConcreteEventPath, p Priority, fabric uint8, data Encoder) (uint64, error) {
	if p > PriorityCritical {
		return 0, fmt.Errorf("im: event priority %d", p)
	}
	w := tlv.NewWriter()
	if data == nil {
		w.StartStruct(tlv.Anonymous())
		w.End()
	} else if err := data.EncodeTLV(w, tlv.Anonymous()); err != nil {
		return 0, err
	}
	b, err := w.Bytes()
	if err != nil {
		return 0, err
	}
	if s.next >= s.reserved {
		if err := s.reserve(); err != nil {
			return 0, err // never reuse a number after a restart
		}
	}
	r := &EventRecord{Path: path, Number: s.next, Priority: p, Fabric: fabric, Data: b}
	if s.cfg.UTC != nil {
		if t, ok := s.cfg.UTC(); ok && t.UnixMilli() >= 0 {
			r.Epoch, r.HasEpoch = uint64(t.UnixMilli()), true
		}
	}
	if !r.HasEpoch {
		r.System = uint64(s.cfg.Clock.Now().Sub(s.start).Milliseconds())
	}
	enc, err := r.encode()
	if err != nil {
		return 0, err
	}
	r.size = len(enc)
	if r.size > MaxEventSize {
		return 0, ErrEventTooLarge
	}
	for i := 0; i <= int(p); i++ { // every buffer on the way to its final one must hold it (CHIP)
		if r.size > s.cfg.Sizes[i] {
			return 0, ErrEventTooLarge
		}
	}
	s.next++
	s.add(0, r)
	if s.onLog != nil {
		s.onLog(r)
	}
	return r.Number, nil
}

// add appends r to buffer i and evicts the oldest records past its size: to the next
// buffer when their priority is higher, else they are dropped (7.14.2).
func (s *EventStore) add(i int, r *EventRecord) {
	s.levels[i] = append(s.levels[i], r)
	s.used[i] += r.size
	for s.used[i] > s.cfg.Sizes[i] {
		old := s.levels[i][0]
		s.levels[i][0] = nil
		s.levels[i] = s.levels[i][1:]
		s.used[i] -= old.size
		if int(old.Priority) > i {
			s.add(i+1, old)
		}
	}
}

// FabricRemoved drops the records associated with a removed fabric (CHIP
// EventManagement::FabricRemoved), so a fabric reusing its index cannot read them.
func (s *EventStore) FabricRemoved(fabric uint8) {
	if fabric == 0 {
		return
	}
	for i := range s.levels {
		kept := s.levels[i][:0]
		for _, r := range s.levels[i] {
			if r.Fabric == fabric {
				s.used[i] -= r.size
				continue
			}
			kept = append(kept, r)
		}
		clear(s.levels[i][len(kept):])
		s.levels[i] = kept
	}
}

// Count is the number of records in the buffer of priority p and the lower ones
// (CHIP GetEventReader(p) counted with TLV::Utilities::Count).
func (s *EventStore) Count(p Priority) int {
	n := 0
	for i := 0; i <= int(p) && i < len(s.levels); i++ {
		n += len(s.levels[i])
	}
	return n
}

// Since returns the records numbered min or more that match, oldest first.
func (s *EventStore) Since(min uint64, match func(*EventRecord) bool) []*EventRecord {
	var out []*EventRecord
	for i := len(s.levels) - 1; i >= 0; i-- { // a higher buffer only holds older records
		for _, r := range s.levels[i] {
			if r.Number >= min && (match == nil || match(r)) {
				out = append(out, r)
			}
		}
	}
	return out
}

// Next is the number the next record gets.
func (s *EventStore) Next() uint64 { return s.next }

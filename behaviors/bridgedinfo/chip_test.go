package bridgedinfo

// Ports of connectedhomeip src/app/clusters/bridged-device-basic-information-server/tests/
// TestBridgedDeviceBasicInformationCluster.cpp (commit 3e201930, vendored in
// third_party/connectedhomeip/app-cluster-tests). CHIP's delegate OnNodeLabelChanged is
// our OnNodeLabel; its LogOnlyEvents generator is an im.EventStore.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	brbinfo "github.com/Domktorymysli/vclu-loom/clusters/bridgeddevicebasicinformation"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type fixture struct {
	t      *testing.T
	s      *Server
	rec    *et.Recorder
	events *im.EventStore
	store  storage.Store
	labels []string
}

func newFixture(t *testing.T, store storage.Store, cfg Config) *fixture {
	t.Helper()
	env, _, rec := et.Env(store)
	ev, err := im.NewEventStore(im.EventStoreConfig{Clock: clock.NewFake(time.Unix(0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, rec: rec, events: ev, store: env.Storage()}
	env.Events = ev
	cfg.OnNodeLabel = func(l string) error { f.labels = append(f.labels, l); return nil }
	if f.s, err = New(env, cfg); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) str(a brbinfo.AttributeID) string {
	f.t.Helper()
	r, err := et.Read(f.s, uint32(a))
	if err != nil {
		f.t.Fatalf("read %#x: %v", a, err)
	}
	v, err := r.String()
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func (f *fixture) writeLabel(v string) error {
	return et.Write(f.s, uint32(brbinfo.AttributeNodeLabel), func(w *tlv.Writer, t tlv.Tag) { w.String(t, v) })
}

func ids(a ...brbinfo.AttributeID) []uint32 {
	var out []uint32
	for _, x := range a {
		out = append(out, uint32(x))
	}
	return out
}

// :219 TestEmptyAttributes, :240 TestPartialAttributes, :270 TestAllAttributes (the subset we serve).
func TestCHIPAttributeLists(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "foo-bar"})
	if got := et.AttributeIDs(f.s); !et.SameSet(got, ids(brbinfo.AttributeUniqueID, brbinfo.AttributeReachable, brbinfo.AttributeNodeLabel)) {
		t.Errorf("empty: %v", got)
	}
	f = newFixture(t, nil, Config{UniqueID: "foo-bar", NodeLabel: "mylabel", SerialNumber: "010203"})
	if got := et.AttributeIDs(f.s); !et.SameSet(got, ids(brbinfo.AttributeUniqueID, brbinfo.AttributeReachable,
		brbinfo.AttributeNodeLabel, brbinfo.AttributeSerialNumber)) {
		t.Errorf("partial: %v", got)
	}
	f = newFixture(t, nil, Config{UniqueID: "foo-bar", NodeLabel: "Remote", VendorName: "ACME", ProductName: "Bridge", SerialNumber: "SN123456"})
	if got := et.AttributeIDs(f.s); !et.SameSet(got, ids(brbinfo.AttributeVendorName, brbinfo.AttributeProductName, brbinfo.AttributeNodeLabel,
		brbinfo.AttributeSerialNumber, brbinfo.AttributeReachable, brbinfo.AttributeUniqueID)) {
		t.Errorf("all: %v", got)
	}
	if _, err := et.Read(f.s, uint32(brbinfo.AttributeProductID)); !errors.Is(err, im.UnsupportedAttribute) {
		t.Errorf("ProductID of a non-Matter device (9.13.5.1 SHALL NOT): %v", err)
	}
}

// :332 TestAttributeReads.
func TestCHIPAttributeReads(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "test-unique-id", NodeLabel: "TestLabel", VendorName: "TestVendor",
		ProductName: "TestProduct", SerialNumber: "SN789"})
	for a, want := range map[brbinfo.AttributeID]string{brbinfo.AttributeUniqueID: "test-unique-id", brbinfo.AttributeVendorName: "TestVendor",
		brbinfo.AttributeProductName: "TestProduct", brbinfo.AttributeNodeLabel: "TestLabel", brbinfo.AttributeSerialNumber: "SN789"} {
		if got := f.str(a); got != want {
			t.Errorf("%#x: %q, want %q", a, got, want)
		}
	}
	if v, err := et.ReadBool(f.s, uint32(brbinfo.AttributeReachable)); err != nil || !v {
		t.Errorf("Reachable %v %v", v, err)
	}
}

// :665 TestReachableChangedEvent, :925 TestReachableChangedSuppression.
func TestCHIPReachableChanged(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "event-dev", Unreachable: true})
	f.s.SetReachable(true)
	recs := f.events.Since(0, nil)
	if len(recs) != 1 || recs[0].Path != (im.ConcreteEventPath{Endpoint: 1, Cluster: brbinfo.ID, Event: uint32(brbinfo.EventReachableChanged)}) {
		t.Fatalf("events %+v", recs)
	}
	var ev brbinfo.ReachableChangedEvent
	r := tlv.NewReader(recs[0].Data)
	if err := r.Next(); err != nil || ev.DecodeTLV(r) != nil || !ev.ReachableNewValue {
		t.Errorf("ReachableNewValue %+v", ev)
	}
	if !f.rec.Dirty(brbinfo.ID, uint32(brbinfo.AttributeReachable)) {
		t.Error("Reachable not reported")
	}

	f.s.SetReachable(true) // same value: no event
	if n := len(f.events.Since(0, nil)); n != 1 {
		t.Errorf("%d events after an unchanged value", n)
	}
	f.s.SetReachable(false)
	if n := len(f.events.Since(0, nil)); n != 2 {
		t.Errorf("%d events after a change", n)
	}
}

// :716 TestFeatureMap and :882 TestAcceptedCommands without an ICD delegate: no BIS, no KeepActive.
func TestCHIPFeatureMapAndCommands(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "no-icd"})
	if f.s.Info().FeatureMap != 0 || len(f.s.Info().Accepted) != 0 {
		t.Errorf("FeatureMap %#x, commands %v", f.s.Info().FeatureMap, f.s.Info().Accepted)
	}
	if _, err := et.Invoke(f.s, uint32(brbinfo.CommandKeepActive), nil); !errors.Is(err, im.UnsupportedCommand) {
		t.Errorf("KeepActive: %v", err)
	}
}

// :761 TestSetNodeLabel, :810 TestSetNodeLabelEmpty.
func TestCHIPSetNodeLabel(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "test-label"})
	if err := f.s.SetNodeLabel("NewLabel"); err != nil || f.str(brbinfo.AttributeNodeLabel) != "NewLabel" {
		t.Fatalf("%v %q", err, f.s.NodeLabel())
	}
	f.rec.Clear()
	if err := f.s.SetNodeLabel("NewLabel"); err != nil || f.rec.Dirty(brbinfo.ID, uint32(brbinfo.AttributeNodeLabel)) {
		t.Errorf("unchanged label: %v, dirty %v", err, f.rec.Changes)
	}
	if err := f.s.SetNodeLabel(""); err != nil || f.str(brbinfo.AttributeNodeLabel) != "" {
		t.Errorf("empty: %v %q", err, f.s.NodeLabel())
	}
	if err := f.s.SetNodeLabel(strings.Repeat("b", 33)); !errors.Is(err, im.ConstraintError) || f.s.NodeLabel() != "" {
		t.Errorf("33 bytes: %v %q", err, f.s.NodeLabel())
	}
}

// :949 TestWriteNodeLabel; the controller's write reaches the application (OnNodeLabelChanged).
func TestCHIPWriteNodeLabel(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "test-unique-id"})
	if err := f.writeLabel("WrittenLabel"); err != nil || f.s.NodeLabel() != "WrittenLabel" {
		t.Fatalf("%v %q", err, f.s.NodeLabel())
	}
	if len(f.labels) != 1 || f.labels[0] != "WrittenLabel" {
		t.Errorf("application told %v", f.labels)
	}
	long := strings.Repeat("a", 32)
	if err := f.writeLabel(long); err != nil || f.s.NodeLabel() != long {
		t.Errorf("32 bytes: %v", err)
	}
	if err := f.writeLabel(strings.Repeat("b", 33)); !errors.Is(err, im.ConstraintError) || f.s.NodeLabel() != long {
		t.Errorf("33 bytes: %v %q", err, f.s.NodeLabel())
	}
	if err := et.WriteUint(f.s, uint32(brbinfo.AttributeNodeLabel), 1); !errors.Is(err, im.InvalidDataType) {
		t.Errorf("uint: %v", err)
	}
}

// :987 TestWriteConfigurationVersion and other attributes: not writable.
func TestCHIPWriteOthers(t *testing.T) {
	f := newFixture(t, nil, Config{UniqueID: "test-unique-id"})
	for _, a := range []brbinfo.AttributeID{brbinfo.AttributeConfigurationVersion, brbinfo.AttributeUniqueID, brbinfo.AttributeReachable} {
		if err := et.WriteUint(f.s, uint32(a), 2); !errors.Is(err, im.UnsupportedWrite) {
			t.Errorf("%#x: %v", a, err)
		}
	}
}

// :1036 TestNodeLabelPersistence, :1084 TestStartupPersistence.
func TestCHIPNodeLabelPersistence(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, store, Config{UniqueID: "test-persistence", NodeLabel: "Initial"})
	if err := f.s.SetNodeLabel("PersistentLabel"); err != nil {
		t.Fatal(err)
	}
	f = newFixture(t, store, Config{UniqueID: "test-persistence", NodeLabel: "ConstructorLabel"})
	if f.s.NodeLabel() != "PersistentLabel" {
		t.Errorf("after restart %q", f.s.NodeLabel())
	}
	// Nothing stored: the configured label is stored at start.
	store = storage.NewMemory()
	newFixture(t, store, Config{UniqueID: "x", NodeLabel: "First"})
	if f = newFixture(t, store, Config{UniqueID: "x", NodeLabel: "Second"}); f.s.NodeLabel() != "First" {
		t.Errorf("initial label not stored: %q", f.s.NodeLabel())
	}
}

func TestStringLimits(t *testing.T) {
	env, _, _ := et.Env(nil)
	if _, err := New(env, Config{}); err == nil {
		t.Error("no UniqueID accepted")
	}
	if _, err := New(env, Config{UniqueID: strings.Repeat("u", 33)}); err == nil {
		t.Error("33-byte UniqueID accepted")
	}
}

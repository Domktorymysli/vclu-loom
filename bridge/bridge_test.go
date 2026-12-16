package bridge_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/bridge"
	"github.com/Domktorymysli/vclu-loom/clock"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	brbinfo "github.com/Domktorymysli/vclu-loom/clusters/bridgeddevicebasicinformation"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// rig is a node without a network and without a loop (calls run inline) over a store
// that survives restarts.
type rig struct {
	t     *testing.T
	store *faultyStore
	n     *node.Node
	b     *bridge.Bridge
	cfg   bridge.Config
	// changes are the attribute changes the node reported.
	changes []endpoint.Change
}

func newRig(t *testing.T, cfg bridge.Config) *rig {
	r := &rig{t: t, store: &faultyStore{Memory: storage.NewMemory()}, cfg: cfg}
	r.start()
	return r
}

// faultyStore fails Keys, and Set of the keys failSet names, on demand.
type faultyStore struct {
	*storage.Memory
	failKeys bool
	failSet  func(key string) bool
}

var errDisk = errors.New("disk error")

func (s *faultyStore) Keys() ([]string, error) {
	if s.failKeys {
		return nil, errDisk
	}
	return s.Memory.Keys()
}

func (s *faultyStore) Set(k string, v []byte) error {
	if s.failSet != nil && s.failSet(k) {
		return errDisk
	}
	return s.Memory.Set(k, v)
}

// start (re)starts the node and the bridge over the same store.
func (r *rig) start() {
	r.t.Helper()
	n, err := node.New(node.Config{Store: r.store, Clock: clock.NewFake(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)),
		Info: root.BasicInfo{VendorID: 0xFFF1, ProductID: 0x8000, UniqueID: "bridge-test"}, Passcode: 20202021, Discriminator: 3840,
		OnAttributeChanged: func(c endpoint.Change) { r.changes = append(r.changes, c) }})
	if err != nil {
		r.t.Fatal(err)
	}
	r.n = n
	if r.b, err = bridge.New(n, r.cfg); err != nil {
		r.t.Fatal(err)
	}
}

// plug adds an On/Off Plug-in Unit and returns its endpoint number.
func (r *rig) plug(uid, name string) uint16 {
	r.t.Helper()
	env, err := r.b.Env(uid)
	if err != nil {
		r.t.Fatal(err)
	}
	env.Go = func(f func()) { f() } // application callbacks inline
	p := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{})
	if _, err := r.b.Add(bridge.Device{UniqueID: uid, Name: name}, p.Endpoint); err != nil {
		r.t.Fatal(err)
	}
	return p.ID
}

func (r *rig) cluster(ep uint16, id uint32) im.Cluster {
	r.t.Helper()
	for _, c := range r.n.Clusters(ep) {
		if c.Info().ID == id {
			return c
		}
	}
	r.t.Fatalf("no cluster %#x on endpoint %d", id, ep)
	return nil
}

func (r *rig) list(ep uint16, a desc.AttributeID) []uint64 {
	r.t.Helper()
	rd, err := et.Read(r.cluster(ep, desc.ID), uint32(a))
	if err != nil {
		r.t.Fatal(err)
	}
	var out []uint64
	if rd.Enter() != nil {
		r.t.Fatal("not a list")
	}
	for rd.Next() == nil && rd.Kind() != tlv.KindEnd {
		if rd.Kind() == tlv.KindStruct { // DeviceTypeStruct: the type
			_ = rd.Enter()
			_ = rd.Next()
			v, _ := rd.Uint()
			out = append(out, v)
			_ = rd.Exit()
			continue
		}
		v, _ := rd.Uint()
		out = append(out, v)
	}
	return out
}

func (r *rig) str(ep uint16, a brbinfo.AttributeID) string {
	r.t.Helper()
	rd, err := et.Read(r.cluster(ep, brbinfo.ID), uint32(a))
	if err != nil {
		r.t.Fatal(err)
	}
	s, _ := rd.String()
	return s
}

func (r *rig) configVersion() uint64 {
	v, _, err := et.ReadUint(r.cluster(0, bi.ID), uint32(bi.AttributeConfigurationVersion))
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

func u(ids ...uint16) []uint64 {
	var out []uint64
	for _, i := range ids {
		out = append(out, uint64(i))
	}
	return out
}

// 9.12.2 and Figure 66: endpoint 0 lists every endpoint, the Aggregator (endpoint 1)
// lists the bridged ones; 9.12.2.3: a bridged endpoint has Bridged Node plus its own
// device type, Bridged Device Basic Information, an empty PartsList; 9.2.7.3 no
// duplicates, no self, single parent.
func TestSpecComposition(t *testing.T) {
	r := newRig(t, bridge.Config{})
	a, b := r.plug("CLU212345678.DOU0001", "Kitchen"), r.plug("CLU212345678.DOU0002", "Hall")
	if a != 2 || b != 3 {
		t.Fatalf("endpoints %d %d", a, b)
	}
	if got := r.list(0, desc.AttributePartsList); !slices.Equal(got, u(1, 2, 3)) {
		t.Errorf("root PartsList %v", got)
	}
	if got := r.list(1, desc.AttributePartsList); !slices.Equal(got, u(2, 3)) {
		t.Errorf("Aggregator PartsList %v", got)
	}
	if got := r.list(1, desc.AttributeDeviceTypeList); !slices.Equal(got, []uint64{0x000E}) {
		t.Errorf("Aggregator DeviceTypeList %v", got)
	}
	if got := r.list(2, desc.AttributeDeviceTypeList); !slices.Equal(got, []uint64{0x010A, 0x0013}) {
		t.Errorf("bridged DeviceTypeList %v", got)
	}
	if got := r.list(2, desc.AttributeServerList); !slices.Equal(got, []uint64{0x03, 0x04, 0x06, 0x1D, 0x39, 0x62}) {
		t.Errorf("bridged ServerList %v", got)
	}
	if got := r.list(2, desc.AttributePartsList); len(got) != 0 {
		t.Errorf("bridged PartsList %v", got)
	}
	if r.str(2, brbinfo.AttributeNodeLabel) != "Kitchen" || r.str(3, brbinfo.AttributeNodeLabel) != "Hall" {
		t.Error("NodeLabel")
	}
	if v, _ := et.ReadBool(r.cluster(2, brbinfo.ID), uint32(brbinfo.AttributeReachable)); !v {
		t.Error("not Reachable")
	}
}

// 9.2.10: new devices count up from the highest number ever used; a removed device's
// number is not given to another; numbers survive a restart whatever the order of Add.
func TestSpecDynamicEndpointAllocation(t *testing.T) {
	r := newRig(t, bridge.Config{})
	r.plug("a", "A")
	r.plug("b", "B")
	r.plug("c", "C")
	if err := r.b.Remove("b"); err != nil {
		t.Fatal(err)
	}
	if got := r.plug("d", "D"); got != 5 {
		t.Errorf("new device after a removal: %d, want 5", got)
	}
	if got := r.plug("b", "B"); got != 3 {
		t.Errorf("the removed device again: %d, want its own 3", got)
	}

	r.start() // restart; the application adds its set in another order
	if got := r.plug("d", "D"); got != 5 {
		t.Errorf("d after restart: %d", got)
	}
	if got := r.plug("a", "A"); got != 2 {
		t.Errorf("a after restart: %d", got)
	}
	if got := r.plug("e", "E"); got != 6 {
		t.Errorf("new device after restart: %d, want 6", got)
	}
	if got := r.list(1, desc.AttributePartsList); !slices.Equal(got, u(2, 5, 6)) {
		t.Errorf("Aggregator PartsList %v", got)
	}

	// The counter lost: numbering continues above every stored number.
	_ = r.store.Delete("bridge.next")
	r.start()
	if got := r.plug("f", "F"); got != 7 {
		t.Errorf("after losing the counter: %d, want 7", got)
	}
}

// 9.2.10 wrap-around: past the last endpoint the lowest number never given is used.
func TestSpecEndpointWrapAround(t *testing.T) {
	r := newRig(t, bridge.Config{})
	r.plug("a", "A") // 2
	r.plug("b", "B") // 3
	if err := r.b.Remove("a"); err != nil {
		t.Fatal(err)
	}
	_ = r.store.Set("bridge.next", binary.LittleEndian.AppendUint32(nil, 0xFFFE))
	r.start()
	r.plug("b", "B")
	if got := r.plug("c", "C"); got != 0xFFFE {
		t.Errorf("last number: %#x", got)
	}
	if got := r.plug("d", "D"); got != 4 {
		t.Errorf("after the last number: %d, want 4 (1 Aggregator, 2 retired, 3 taken)", got)
	}
}

// 9.12.6 and 9.2.11: ConfigurationVersion grows when the set changes, not when the same
// set is declared again after a restart.
func TestSpecConfigurationVersion(t *testing.T) {
	r := newRig(t, bridge.Config{})
	v0 := r.configVersion()
	r.plug("a", "A")
	r.plug("b", "B")
	if got := r.configVersion(); got != v0+2 {
		t.Errorf("after two adds %d, want %d", got, v0+2)
	}
	r.start()
	r.plug("a", "A")
	r.plug("b", "B")
	if got := r.configVersion(); got != v0+2 {
		t.Errorf("same set after a restart: %d", got)
	}
	_ = r.b.Remove("a")
	if got := r.configVersion(); got != v0+3 {
		t.Errorf("after Remove %d", got)
	}
}

// A device of the last run that the application no longer declares: Prune removes its
// state once, keeps its number retired.
func TestPrune(t *testing.T) {
	r := newRig(t, bridge.Config{})
	r.plug("a", "A")
	r.plug("b", "B")
	r.start()
	r.plug("a", "A")
	v := r.configVersion()
	if gone, err := r.b.Prune(); err != nil || !slices.Equal(gone, []string{"b"}) {
		t.Fatalf("Prune: %v %v", gone, err)
	}
	keys, _ := r.store.Keys()
	if slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, endpoint.AttrPrefix(3)) }) {
		t.Error("b's state kept")
	}
	if r.configVersion() != v+1 {
		t.Error("ConfigurationVersion")
	}
	if gone, _ := r.b.Prune(); len(gone) != 0 {
		t.Errorf("second Prune: %v", gone)
	}
	if got := r.plug("c", "C"); got != 4 {
		t.Errorf("new device: %d, want 4", got)
	}
}

// 9.12.7 names: a controller's NodeLabel stays across a restart while the application's
// name is unchanged; a new application name wins.
func TestNames(t *testing.T) {
	var renamed []string
	r := newRig(t, bridge.Config{OnRename: func(uid, l string) { renamed = append(renamed, uid+"="+l) }})
	ep := r.plug("a", "Kitchen")
	err := et.Write(r.cluster(ep, brbinfo.ID), uint32(brbinfo.AttributeNodeLabel), func(w *tlv.Writer, t tlv.Tag) { w.String(t, "Cucina") })
	if err != nil || !slices.Equal(renamed, []string{"a=Cucina"}) {
		t.Fatalf("write: %v %v", err, renamed)
	}
	r.start()
	r.plug("a", "Kitchen")
	if got := r.str(ep, brbinfo.AttributeNodeLabel); got != "Cucina" {
		t.Errorf("controller's label after restart: %q", got)
	}
	r.start()
	r.plug("a", "Kuchnia")
	if got := r.str(ep, brbinfo.AttributeNodeLabel); got != "Kuchnia" {
		t.Errorf("new application name: %q", got)
	}
	if err := r.b.Rename("a", "Jadalnia"); err != nil || r.str(ep, brbinfo.AttributeNodeLabel) != "Jadalnia" {
		t.Errorf("Rename: %v", err)
	}
	r.start()
	r.plug("a", "Jadalnia")
	if got := r.str(ep, brbinfo.AttributeNodeLabel); got != "Jadalnia" {
		t.Errorf("after Rename and restart: %q", got)
	}
	if err := r.b.Rename("x", "y"); !errors.Is(err, bridge.ErrUnknown) {
		t.Errorf("Rename of an unknown device: %v", err)
	}
}

// 9.13.5.3: UniqueID is stable, not the application's key, and changes with a factory reset.
func TestUniqueID(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("CLU212345678.DOU0001", "Kitchen")
	id := r.str(ep, brbinfo.AttributeUniqueID)
	if len(id) != 32 || strings.Contains(id, "CLU") {
		t.Errorf("UniqueID %q", id)
	}
	r.start()
	r.plug("CLU212345678.DOU0001", "Kitchen")
	if r.str(ep, brbinfo.AttributeUniqueID) != id {
		t.Error("UniqueID changed across a restart")
	}
	other := newRig(t, bridge.Config{}) // a factory-reset bridge
	if other.str(other.plug("CLU212345678.DOU0001", "Kitchen"), brbinfo.AttributeUniqueID) == id {
		t.Error("UniqueID survived a factory reset")
	}
}

// 9.13.5.2, 9.13.7.2: Reachable and ReachableChanged.
func TestReachable(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("a", "A")
	if err := r.b.SetReachable("a", false); err != nil {
		t.Fatal(err)
	}
	if v, _ := et.ReadBool(r.cluster(ep, brbinfo.ID), uint32(brbinfo.AttributeReachable)); v {
		t.Error("still Reachable")
	}
	evs := r.n.Events().Since(0, func(e *im.EventRecord) bool { return e.Path.Cluster == brbinfo.ID })
	if len(evs) != 1 || evs[0].Path.Endpoint != ep || evs[0].Path.Event != uint32(brbinfo.EventReachableChanged) {
		t.Errorf("events %+v", evs)
	}
}

func TestErrors(t *testing.T) {
	r := newRig(t, bridge.Config{MaxDevices: 2})
	r.plug("a", "A")
	if _, err := r.b.Env("a"); !errors.Is(err, bridge.ErrExists) {
		t.Errorf("Env of an exposed device: %v", err)
	}
	envB, _ := r.b.Env("b")
	envC, _ := r.b.Env("c")
	if _, err := r.b.Add(bridge.Device{UniqueID: "b", Name: "B"}, devices.NewOnOffPlugInUnit(envC, devices.OnOffConfig{}).Endpoint); err == nil {
		t.Error("b added on c's endpoint")
	}
	if _, err := r.b.Add(bridge.Device{UniqueID: "b", Name: "B"}, devices.NewOnOffPlugInUnit(envB, devices.OnOffConfig{}).Endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Add(bridge.Device{UniqueID: "c", Name: "C"}, devices.NewOnOffPlugInUnit(envC, devices.OnOffConfig{}).Endpoint); !errors.Is(err, bridge.ErrFull) {
		t.Errorf("third of two: %v", err)
	}
	if _, err := r.b.Env(strings.Repeat("k", 65)); err == nil {
		t.Error("65-byte UniqueID")
	}
	if _, err := r.b.Add(bridge.Device{UniqueID: "c", Name: strings.Repeat("n", 33)}, nil); err == nil {
		t.Error("33-byte name")
	}
	if err := r.b.Remove("zzz"); !errors.Is(err, bridge.ErrUnknown) {
		t.Errorf("Remove unknown: %v", err)
	}
}

// The Aggregator keeps its stored endpoint; a native endpoint the application placed
// above it is skipped by the numbering.
func TestAggregatorEndpoint(t *testing.T) {
	r := newRig(t, bridge.Config{Aggregator: 10})
	if r.b.AggregatorEndpoint() != 10 || r.plug("a", "A") != 11 {
		t.Fatal("aggregator 10, first device 11")
	}
	if err := r.n.AddEndpoint(12, r.cluster(11, desc.ID)); err != nil {
		t.Fatal(err)
	}
	if got := r.plug("b", "B"); got != 13 {
		t.Errorf("past a native endpoint: %d", got)
	}
	r.cfg.Aggregator = 1
	r.start()
	if r.b.AggregatorEndpoint() != 10 {
		t.Error("stored Aggregator endpoint not kept")
	}
}

// Sensor events reach the node's event log through endpoint.Env, without configuration.
func TestSensorEventsThroughEnv(t *testing.T) {
	r := newRig(t, bridge.Config{})
	env, err := r.b.Env("contact")
	if err != nil {
		t.Fatal(err)
	}
	c := devices.NewContactSensor(env, devices.SensorConfig{})
	if _, err := r.b.Add(bridge.Device{UniqueID: "contact", Name: "Window"}, c.Endpoint); err != nil {
		t.Fatal(err)
	}
	c.State.SetStateValue(true)
	evs := r.n.Events().Since(0, func(e *im.EventRecord) bool { return e.Path.Endpoint == c.ID })
	if len(evs) != 1 || evs[0].Path.Cluster != 0x0045 {
		t.Errorf("events %+v", evs)
	}
}

// devKey is the bridge's storage key of a device record (bridge.go deviceKey).
func devKey(uid string) string {
	h := sha256.Sum256([]byte(uid))
	return "bridge.dev." + hex.EncodeToString(h[:16])
}

// An Add whose endpoint cannot attach (a native endpoint took the number) stores nothing
// Active: after a restart Prune leaves that endpoint's state alone.
func TestAddFailureStoresNothing(t *testing.T) {
	r := newRig(t, bridge.Config{})
	env, err := r.b.Env("a")
	if err != nil {
		t.Fatal(err)
	}
	p := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{})
	if err := r.n.AddEndpoint(p.ID, r.cluster(1, desc.ID)); err != nil { // the native endpoint
		t.Fatal(err)
	}
	if _, err := r.b.Add(bridge.Device{UniqueID: "a", Name: "A"}, p.Endpoint); err == nil {
		t.Fatal("Add on a taken endpoint succeeded")
	}
	native := endpoint.AttrPrefix(p.ID) + "native"
	_ = r.store.Set(native, []byte{1})
	r.start()
	if gone, _ := r.b.Prune(); len(gone) != 0 {
		t.Errorf("Prune removed %v", gone)
	}
	if _, err := r.store.Get(native); err != nil {
		t.Errorf("state of endpoint %d deleted: %v", p.ID, err)
	}
}

// Records on the Aggregator's endpoint or sharing an endpoint are skipped at load, so
// Prune never deletes a live endpoint's state; their numbers are not given again.
func TestLoadSkipsTakenEndpoints(t *testing.T) {
	r := newRig(t, bridge.Config{})
	for uid, ep := range map[string]int{"on-aggregator": 1, "twin-1": 5, "twin-2": 5} {
		_ = r.store.Set(devKey(uid), fmt.Appendf(nil, `{"uid":%q,"ep":%d,"active":true}`, uid, ep))
	}
	for _, ep := range []uint16{1, 5} {
		_ = r.store.Set(endpoint.AttrPrefix(ep)+"x", []byte{1})
	}
	r.start()
	if gone, _ := r.b.Prune(); len(gone) != 0 {
		t.Errorf("Prune removed %v", gone)
	}
	for _, ep := range []uint16{1, 5} {
		if _, err := r.store.Get(endpoint.AttrPrefix(ep) + "x"); err != nil {
			t.Errorf("state of endpoint %d deleted", ep)
		}
	}
	if got := r.plug("new", "New"); got == 5 || got == 1 {
		t.Errorf("new device on endpoint %d", got)
	}
}

// A Remove whose storage cleanup fails still takes the device away: it is gone from
// the bridge and the PartsLists, and it can be added again (review 2026-12-16).
func TestRemoveStorageFailure(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("a", "A")
	v := r.configVersion()
	r.changes = nil
	r.store.failKeys = true
	if err := r.b.Remove("a"); !errors.Is(err, errDisk) {
		t.Fatalf("Remove: %v", err)
	}
	r.store.failKeys = false
	if d := r.b.Devices(); len(d) != 0 || slices.Contains(r.list(1, desc.AttributePartsList), uint64(ep)) {
		t.Fatalf("devices %v, PartsList %v", d, r.list(1, desc.AttributePartsList))
	}
	rootParts := endpoint.Change{Endpoint: 0, Cluster: desc.ID, Attribute: uint32(desc.AttributePartsList)}
	if !slices.Contains(r.changes, rootParts) || slices.Contains(r.list(0, desc.AttributePartsList), uint64(ep)) {
		t.Errorf("root PartsList not reported (changes %v) or still lists %d: %v", r.changes, ep, r.list(0, desc.AttributePartsList))
	}
	if got := r.configVersion(); got != v+1 {
		t.Errorf("ConfigurationVersion %d, want %d", got, v+1)
	}
	if err := r.b.Remove("a"); !errors.Is(err, bridge.ErrUnknown) {
		t.Errorf("second Remove: %v", err)
	}
	if got := r.plug("a", "A"); got != ep {
		t.Errorf("re-added on endpoint %d, want %d", got, ep)
	}
}

// An Add whose ConfigurationVersion cannot be stored exposes nothing: a retry with
// the same endpoint succeeds (review 2026-12-16).
func TestAddConfigVersionFailure(t *testing.T) {
	r := newRig(t, bridge.Config{})
	env, err := r.b.Env("a")
	if err != nil {
		t.Fatal(err)
	}
	env.Go = func(f func()) { f() }
	p := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{})
	r.store.failSet = func(k string) bool { return k == "basic-configversion" }
	if bd, err := r.b.Add(bridge.Device{UniqueID: "a", Name: "A"}, p.Endpoint); !errors.Is(err, errDisk) || bd != nil {
		t.Fatalf("Add: %v %v", bd, err)
	}
	if d := r.b.Devices(); len(d) != 0 || r.n.Clusters(p.ID) != nil {
		t.Fatalf("after the failed Add: devices %v, endpoint attached %v", d, r.n.Clusters(p.ID) != nil)
	}
	r.store.failSet = nil
	v := r.configVersion()
	if _, err := r.b.Add(bridge.Device{UniqueID: "a", Name: "A"}, p.Endpoint); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if r.configVersion() != v+1 || !slices.Contains(r.list(1, desc.AttributePartsList), uint64(p.ID)) {
		t.Errorf("retry: ConfigurationVersion %d (want %d), PartsList %v", r.configVersion(), v+1, r.list(1, desc.AttributePartsList))
	}
}

// A Prune that fails part way still increases ConfigurationVersion for the devices it
// removed (review 2026-12-16).
func TestPrunePartialFailure(t *testing.T) {
	r := newRig(t, bridge.Config{})
	r.plug("a", "A")
	r.plug("b", "B")
	r.start()
	v := r.configVersion()
	retired := 0
	r.store.failSet = func(k string) bool {
		if strings.HasPrefix(k, "bridge.dev.") {
			retired++
			return retired > 1 // the second record cannot be retired
		}
		return false
	}
	gone, err := r.b.Prune()
	if !errors.Is(err, errDisk) || len(gone) != 1 {
		t.Fatalf("Prune: %v %v", gone, err)
	}
	if got := r.configVersion(); got != v+1 {
		t.Errorf("ConfigurationVersion %d, want %d", got, v+1)
	}
}

// A device whose record cannot be retired stays to prune: a retried Prune removes it
// and increases ConfigurationVersion (review 2026-12-16).
func TestPruneRetireFailureRetried(t *testing.T) {
	r := newRig(t, bridge.Config{})
	r.plug("a", "A")
	r.start()
	v := r.configVersion()
	r.store.failSet = func(k string) bool { return strings.HasPrefix(k, "bridge.dev.") }
	if gone, err := r.b.Prune(); !errors.Is(err, errDisk) || len(gone) != 0 {
		t.Fatalf("Prune: %v %v", gone, err)
	}
	r.store.failSet = nil
	if gone, err := r.b.Prune(); err != nil || !slices.Equal(gone, []string{"a"}) {
		t.Fatalf("retried Prune: %v %v", gone, err)
	}
	if got := r.configVersion(); got != v+1 {
		t.Errorf("ConfigurationVersion %d, want %d", got, v+1)
	}
}

// State left by a Remove that could not delete it is not loaded when the device is
// added again (review 2026-12-16).
func TestReAddAfterRemoveStorageFailure(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("a", "A")
	if _, err := et.Invoke(r.cluster(ep, onoff.ID), uint32(onoff.CommandOn), nil); err != nil {
		t.Fatal(err)
	}
	r.store.failKeys = true
	if err := r.b.Remove("a"); !errors.Is(err, errDisk) {
		t.Fatalf("Remove: %v", err)
	}
	r.store.failKeys = false
	r.plug("a", "A")
	if on, err := et.ReadBool(r.cluster(ep, onoff.ID), uint32(onoff.AttributeOnOff)); err != nil || on {
		t.Errorf("re-added OnOff %v %v, want false", on, err)
	}
}

// Env of a retired device whose endpoint the application took fails and leaves that
// endpoint's state alone (review 2026-12-16).
func TestEnvRetiredOnTakenEndpoint(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("a", "A")
	if err := r.b.Remove("a"); err != nil {
		t.Fatal(err)
	}
	r.start()
	if err := r.n.AddEndpoint(ep, r.cluster(1, desc.ID)); err != nil { // the native endpoint
		t.Fatal(err)
	}
	native := endpoint.AttrPrefix(ep) + "native"
	_ = r.store.Set(native, []byte{1})
	if _, err := r.b.Env("a"); err == nil {
		t.Error("Env on a taken endpoint succeeded")
	}
	if _, err := r.store.Get(native); err != nil {
		t.Errorf("state of endpoint %d deleted: %v", ep, err)
	}
}

// An Active device keeps its cluster state across a restart: re-added on the same
// endpoint, its OnOff is still on (review 2026-12-16).
func TestActiveStateSurvivesRestart(t *testing.T) {
	r := newRig(t, bridge.Config{})
	ep := r.plug("a", "A")
	if _, err := et.Invoke(r.cluster(ep, onoff.ID), uint32(onoff.CommandOn), nil); err != nil {
		t.Fatal(err)
	}
	r.start()
	if got := r.plug("a", "A"); got != ep {
		t.Fatalf("re-added on endpoint %d, want %d", got, ep)
	}
	if on, err := et.ReadBool(r.cluster(ep, onoff.ID), uint32(onoff.AttributeOnOff)); err != nil || !on {
		t.Errorf("OnOff after restart %v %v, want true", on, err)
	}
}

// Creating a bridged device never drives its outputs: the bridged device keeps its own
// state (9.12.4.1 forwards commands only), StartUpOnOff and StartUpCurrentLevel are the
// bridged device's power-up, not the bridge's; the application reports what it sees.
func TestCreationDoesNotDriveOutputs(t *testing.T) {
	r := newRig(t, bridge.Config{})
	var calls []string
	add := func() (plug, lamp uint16) {
		env, err := r.b.Env("plug")
		if err != nil {
			t.Fatal(err)
		}
		env.Go = func(f func()) { f() }
		p := devices.NewOnOffLight(env, devices.OnOffConfig{
			SetOn: func(on bool) error { calls = append(calls, fmt.Sprint("plug on ", on)); return nil }})
		if _, err := r.b.Add(bridge.Device{UniqueID: "plug", Name: "Plug"}, p.Endpoint); err != nil {
			t.Fatal(err)
		}
		if env, err = r.b.Env("lamp"); err != nil {
			t.Fatal(err)
		}
		env.Go = func(f func()) { f() }
		l := devices.NewDimmableLight(env, devices.LightConfig{
			SetOn:    func(on bool) error { calls = append(calls, fmt.Sprint("lamp on ", on)); return nil },
			SetLevel: func(v uint8) error { calls = append(calls, fmt.Sprint("lamp level ", v)); return nil }})
		if _, err := r.b.Add(bridge.Device{UniqueID: "lamp", Name: "Lamp"}, l.Endpoint); err != nil {
			t.Fatal(err)
		}
		return p.ID, l.ID
	}
	plug, lamp := add()
	if len(calls) != 0 {
		t.Fatalf("first creation drove outputs: %v", calls)
	}
	for _, ep := range []uint16{plug, lamp} {
		if _, err := et.Invoke(r.cluster(ep, onoff.ID), uint32(onoff.CommandOn), nil); err != nil {
			t.Fatal(err)
		}
		if err := et.WriteUint(r.cluster(ep, onoff.ID), uint32(onoff.AttributeStartUpOnOff), uint64(onoff.StartUpOnOffToggle)); err != nil {
			t.Fatal(err)
		}
	}
	mtl := &lc.MoveToLevelRequest{Level: 200, TransitionTime: dm.NonNull[uint16](0)}
	if _, err := et.Invoke(r.cluster(lamp, lc.ID), uint32(lc.CommandMoveToLevel), mtl); err != nil {
		t.Fatal(err)
	}
	if err := et.WriteUint(r.cluster(lamp, lc.ID), uint32(lc.AttributeStartUpCurrentLevel), 50); err != nil {
		t.Fatal(err)
	}
	calls = nil

	r.start()
	if p, l := add(); p != plug || l != lamp {
		t.Fatalf("re-added on %d, %d", p, l)
	}
	if len(calls) != 0 {
		t.Errorf("restart drove outputs: %v", calls)
	}
	for _, ep := range []uint16{plug, lamp} {
		if on, err := et.ReadBool(r.cluster(ep, onoff.ID), uint32(onoff.AttributeOnOff)); err != nil || !on {
			t.Errorf("endpoint %d OnOff %v %v, want the stored true", ep, on, err)
		}
	}
	if v, _, err := et.ReadUint(r.cluster(lamp, lc.ID), uint32(lc.AttributeCurrentLevel)); err != nil || v != 200 {
		t.Errorf("CurrentLevel %d %v, want the stored 200", v, err)
	}
	// A command still reaches the output.
	if _, err := et.Invoke(r.cluster(plug, onoff.ID), uint32(onoff.CommandOff), nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"plug on false"}) {
		t.Errorf("Off drove %v", calls)
	}
}

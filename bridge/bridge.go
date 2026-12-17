// Package bridge exposes non-Matter devices as bridged devices of one node (Matter Core
// Specification 1.6.1, 9.12): an Aggregator endpoint whose PartsList lists them, each
// with Bridged Device Basic Information (9.13) and the Bridged Node device type, added
// and removed at runtime. Endpoint numbers follow 9.2.10: a device keeps its number
// across restarts and removals, a new device gets a number above every one used before,
// and a number is never given to another device. The map is stored before the endpoint
// appears. connectedhomeip counterpart: examples/bridge-app (AddDeviceEndpoint).
// CONFORMANCE.md lists the tests and the choices.
//
// A device built on Env is bridged (endpoint.Env.Bridged): creating it drives no output
// and applies no StartUp* attribute, since its own state stands; the application reports it.
//
// The API is provisional (docs/notes/app-api.md). Methods post to the node loop and wait,
// like node.Add; from a node callback on the loop (OnAttributeChanged) they run at once.
package bridge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Domktorymysli/vclu-loom/behaviors/bridgedinfo"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Device types of the Device Library (data_model/1.4.2/device_types Aggregator.xml, BridgedNode.xml).
var (
	Aggregator  = endpoint.DeviceType{ID: 0x000E, Revision: 2}
	BridgedNode = endpoint.DeviceType{ID: 0x0013, Revision: 3}
)

// DefaultMaxDevices bounds the bridged devices. connectedhomeip's bridge-app sizes a static
// table (CHIP_DEVICE_CONFIG_DYNAMIC_ENDPOINT_COUNT, 16); here it bounds memory and the
// PartsList (256 entries are under 800 bytes of TLV).
const DefaultMaxDevices = 256

// MaxUniqueID bounds Device.UniqueID.
const MaxUniqueID = 64

var (
	ErrExists   = errors.New("bridge: device already added")
	ErrUnknown  = errors.New("bridge: no such device")
	ErrFull     = errors.New("bridge: too many devices")
	ErrNoNumber = errors.New("bridge: no endpoint number left")
)

// Config configures a Bridge.
type Config struct {
	// Aggregator is the Aggregator's endpoint at the first start (0: 1); later starts keep the stored one.
	// Native endpoints of the application go below it.
	Aggregator uint16
	MaxDevices int // 0: DefaultMaxDevices
	// OnRename is told, outside the loop, about a NodeLabel a controller wrote.
	OnRename func(uniqueID, label string)
}

// Device describes a bridged device.
type Device struct {
	// UniqueID is the application's stable key of the device (1-64 bytes), e.g. "CLU212345678.DOU0001".
	// It keeps the endpoint number; the UniqueID attribute is derived from it (see CONFORMANCE.md).
	UniqueID string
	Name     string // NodeLabel, at most 32 bytes
	// Optional Bridged Device Basic Information attributes, at most 32 bytes each.
	VendorName, ProductName, SerialNumber string
	Unreachable                           bool // start with Reachable false
}

// Bridge is the Aggregator and its bridged devices. Its state belongs to the node loop.
type Bridge struct {
	n       *node.Node
	cfg     Config
	store   storage.Store
	agg     uint16
	next    uint32 // next new endpoint number; past 0xFFFE numbers wrap (9.2.10)
	salt    []byte
	known   map[string]*record // every device ever seen
	taken   []uint16           // numbers of skipped records: never given again
	present map[string]*Bridged
	aggDesc *endpoint.Descriptor
}

// record is what is stored per device.
type record struct {
	UID    string `json:"uid"`
	EP     uint16 `json:"ep"`
	Active bool   `json:"active,omitempty"` // exposed at the last change
	Name   string `json:"name,omitempty"`   // the Device.Name NodeLabel came from
}

const (
	keyAggregator = "bridge.aggregator"
	keyNext       = "bridge.next"
	keySalt       = "bridge.salt"
	keyDevice     = "bridge.dev."
)

func deviceKey(uid string) string {
	h := sha256.Sum256([]byte(uid))
	return keyDevice + hex.EncodeToString(h[:16])
}

// New loads the endpoint map and adds the Aggregator endpoint. It waits for the loop.
func New(n *node.Node, cfg Config) (*Bridge, error) {
	if cfg.MaxDevices <= 0 {
		cfg.MaxDevices = DefaultMaxDevices
	}
	b := &Bridge{n: n, cfg: cfg, store: n.Store(), known: map[string]*record{}, present: map[string]*Bridged{}}
	return b, n.Do(func() error {
		if err := b.load(); err != nil {
			return err
		}
		env := n.Env(b.agg)
		b.aggDesc = endpoint.NewDescriptor(env, func() []endpoint.DeviceType { return []endpoint.DeviceType{Aggregator} },
			func() []im.Cluster { return []im.Cluster{b.aggDesc} }, b.parts)
		return n.Attach(b.agg, aggregator{b})
	})
}

func (b *Bridge) load() error {
	v, err := b.store.Get(keyAggregator)
	switch {
	case err == nil && len(v) == 2 && binary.LittleEndian.Uint16(v) != 0:
		b.agg = binary.LittleEndian.Uint16(v)
	case err == nil || errors.Is(err, storage.ErrNotFound):
		b.agg = max(b.cfg.Aggregator, 1)
		if err := b.store.Set(keyAggregator, binary.LittleEndian.AppendUint16(nil, b.agg)); err != nil {
			return err
		}
	default:
		return err
	}
	if v, err := b.store.Get(keyNext); err == nil && len(v) == 4 {
		b.next = binary.LittleEndian.Uint32(v)
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	b.next = max(b.next, uint32(b.agg)+1)
	if b.salt, err = b.store.Get(keySalt); errors.Is(err, storage.ErrNotFound) || err == nil && len(b.salt) != 16 {
		b.salt = make([]byte, 16)
		if _, err := io.ReadFull(b.n.Env(0).Rand, b.salt); err != nil {
			return err
		}
		if err := b.store.Set(keySalt, b.salt); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	keys, err := b.store.Keys()
	if err != nil {
		return err
	}
	owners := map[uint16][]string{}
	for _, k := range keys {
		if !strings.HasPrefix(k, keyDevice) {
			continue
		}
		v, err := b.store.Get(k)
		if err != nil {
			return err
		}
		var r record
		if json.Unmarshal(v, &r) != nil || r.EP == 0 || r.EP == 0xFFFF || deviceKey(r.UID) != k {
			b.n.Env(0).Log("bridge: unreadable record %s skipped", k)
			continue
		}
		// A number already given stays above the next one, even if "next" was lost.
		b.next = max(b.next, uint32(r.EP)+1)
		b.known[r.UID] = &r
		owners[r.EP] = append(owners[r.EP], r.UID)
	}
	// A record on the Aggregator's endpoint or sharing one with another is not trusted:
	// Prune would delete the state of a live endpoint. Its number stays used.
	for ep, uids := range owners {
		if ep == b.agg || len(uids) > 1 {
			for _, uid := range uids {
				b.n.Env(0).Log("bridge: record of %q on endpoint %d skipped (endpoint taken)", uid, ep)
				delete(b.known, uid)
				b.taken = append(b.taken, ep)
			}
		}
	}
	return nil
}

func (b *Bridge) save(r *record) error {
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return b.store.Set(deviceKey(r.UID), v)
}

// parts is the Aggregator's PartsList: the bridged endpoints in ascending order.
func (b *Bridge) parts() []uint16 {
	out := make([]uint16, 0, len(b.present))
	for _, d := range b.present {
		out = append(out, d.ID)
	}
	slices.Sort(out)
	return out
}

func (b *Bridge) partsChanged() {
	b.aggDesc.Notify(uint32(desc.AttributePartsList), false)
}

// assign returns the device's record, giving a new device the next endpoint number
// (9.2.10) and storing it before anything is exposed.
func (b *Bridge) assign(uid string) (*record, error) {
	if r, ok := b.known[uid]; ok {
		return r, nil
	}
	used := func(id uint32) bool {
		return id == uint32(b.agg) || b.n.Clusters(uint16(id)) != nil
	}
	for b.next <= 0xFFFE && used(b.next) {
		b.next++
	}
	id := b.next
	if id > 0xFFFE { // exhausted: the lowest number never given (9.2.10 wrap-around)
		given := map[uint16]bool{}
		for _, r := range b.known {
			given[r.EP] = true
		}
		for _, ep := range b.taken {
			given[ep] = true
		}
		id = 0
		for c := uint32(1); c <= 0xFFFE; c++ {
			if !used(c) && !given[uint16(c)] {
				id = c
				break
			}
		}
		if id == 0 {
			return nil, ErrNoNumber
		}
	} else {
		b.next++
		if err := b.store.Set(keyNext, binary.LittleEndian.AppendUint32(nil, b.next)); err != nil {
			return nil, err
		}
	}
	r := &record{UID: uid, EP: uint16(id)}
	if err := b.save(r); err != nil {
		return nil, err
	}
	b.known[uid] = r
	return r, nil
}

func checkUID(uid string) error {
	if uid == "" || len(uid) > MaxUniqueID {
		return fmt.Errorf("bridge: UniqueID %q: 1 to %d bytes", uid, MaxUniqueID)
	}
	return nil
}

// Env returns the environment for the device's cluster servers, on the device's
// endpoint: its stored number, or a new one stored now.
func (b *Bridge) Env(uniqueID string) (*endpoint.Env, error) {
	if err := checkUID(uniqueID); err != nil {
		return nil, err
	}
	var id uint16
	err := b.n.Do(func() error {
		if b.present[uniqueID] != nil {
			return ErrExists
		}
		r, err := b.assign(uniqueID)
		if err != nil {
			return err
		}
		id = r.EP
		if r.Active {
			return nil
		}
		if b.n.Clusters(id) != nil { // the application's endpoint: its state is not ours
			return fmt.Errorf("bridge: endpoint %d of %q is taken", id, uniqueID)
		}
		// A retired device has no state: clear what a failed Remove left behind.
		return node.DeleteState(b.store, id)
	})
	if err != nil {
		return nil, err
	}
	env := b.n.Env(id)
	env.Bridged = true
	return env, nil
}

// attributeUniqueID is the UniqueID attribute: an HMAC of the application's key under
// a salt stored with the bridge, so it is stable, reveals nothing of the key and changes
// with a factory reset (9.13.5.3).
func (b *Bridge) attributeUniqueID(uid string) string {
	m := hmac.New(sha256.New, b.salt)
	m.Write([]byte(uid))
	return hex.EncodeToString(m.Sum(nil))[:bridgedinfo.MaxString]
}

// Add exposes a device built on the Env of its UniqueID: Bridged Node is added to its
// device types, Bridged Device Basic Information and a Descriptor listing it to its
// clusters, and it appears in the PartsLists. The first exposure, or one after Remove or
// Prune, increases ConfigurationVersion (9.12.6); re-adding the devices of the last run
// after a restart does not.
func (b *Bridge) Add(d Device, e *endpoint.Endpoint) (*Bridged, error) {
	if err := checkUID(d.UniqueID); err != nil {
		return nil, err
	}
	if len(d.Name) > bridgedinfo.MaxString {
		return nil, fmt.Errorf("bridge: Name %q longer than %d bytes", d.Name, bridgedinfo.MaxString)
	}
	var bd *Bridged
	err := b.n.Do(func() error {
		r, ok := b.known[d.UniqueID]
		switch {
		case !ok || r.EP != e.ID:
			return fmt.Errorf("bridge: endpoint %d is not %q's; build it on Env(%q)", e.ID, d.UniqueID, d.UniqueID)
		case b.present[d.UniqueID] != nil:
			return ErrExists
		case len(b.present) >= b.cfg.MaxDevices:
			return ErrFull
		}
		cfg := bridgedinfo.Config{UniqueID: b.attributeUniqueID(d.UniqueID), NodeLabel: d.Name, VendorName: d.VendorName,
			ProductName: d.ProductName, SerialNumber: d.SerialNumber, Unreachable: d.Unreachable}
		if b.cfg.OnRename != nil {
			cfg.OnNodeLabel = func(l string) error { b.cfg.OnRename(d.UniqueID, l); return nil }
		}
		info, err := bridgedinfo.New(e.Env, cfg)
		if err != nil {
			return err
		}
		if r.Name != d.Name { // the application renamed it: its name wins over a stored label
			if err := info.SetNodeLabel(d.Name); err != nil {
				return err
			}
		}
		if !e.HasDeviceType(BridgedNode.ID) {
			e.Types = append(e.Types, BridgedNode)
		}
		// Increased before anything is exposed: a failure leaves nothing to undo.
		first := !r.Active
		if first {
			if err := b.n.ConfigurationChanged(); err != nil {
				return err
			}
		}
		bd = newBridged(d.UniqueID, e, info)
		if err := b.n.Attach(e.ID, bd); err != nil {
			return err
		}
		// Stored only once attached: an Active record of a device that never appeared
		// would let Prune delete the state of whatever holds its endpoint.
		saved := *r
		r.Active, r.Name = true, d.Name
		if err := b.save(r); err != nil {
			*r = saved
			_ = b.n.Detach(e.ID)
			return err
		}
		b.present[d.UniqueID] = bd
		b.partsChanged()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bd, nil
}

// Remove takes a device away: its endpoint and stored state go, its number stays
// with its UniqueID and is never given to another device. A storage error is
// returned, but the device is removed and can be added again.
func (b *Bridge) Remove(uniqueID string) error {
	return b.n.Do(func() error {
		bd := b.present[uniqueID]
		if bd == nil {
			return ErrUnknown
		}
		err := b.n.Detach(bd.ID) // the endpoint is gone also when its state could not be deleted
		delete(b.present, uniqueID)
		b.partsChanged()
		return errors.Join(err, b.retire(b.known[uniqueID]), b.n.ConfigurationChanged())
	})
}

func (b *Bridge) retire(r *record) error {
	r.Active, r.Name = false, ""
	return b.save(r)
}

// Prune removes the stored state of devices that were exposed in an earlier run and
// have not been added in this one, and returns their UniqueIDs. Call it once the
// application has added every device it has (the set it declares at each start).
func (b *Bridge) Prune() ([]string, error) {
	var gone []string
	err := b.n.Do(func() error {
		var err error
		for uid, r := range b.known {
			if !r.Active || b.present[uid] != nil {
				continue
			}
			if err = node.DeleteState(b.store, r.EP); err != nil {
				break
			}
			saved := *r
			if err = b.retire(r); err != nil {
				*r = saved // still Active: a retried Prune removes it
				break
			}
			gone = append(gone, uid)
		}
		if len(gone) == 0 {
			return err
		}
		// The devices removed before a failure count too.
		return errors.Join(err, b.n.ConfigurationChanged())
	})
	slices.Sort(gone)
	return gone, err
}

// Rename sets a device's NodeLabel (9.12.7).
func (b *Bridge) Rename(uniqueID, name string) error {
	return b.n.Do(func() error {
		bd := b.present[uniqueID]
		if bd == nil {
			return ErrUnknown
		}
		if err := bd.Info.SetNodeLabel(name); err != nil {
			return err
		}
		r := b.known[uniqueID]
		r.Name = name
		return b.save(r)
	})
}

// SetReachable sets a device's Reachable attribute (9.13.5.2); a change logs ReachableChanged.
func (b *Bridge) SetReachable(uniqueID string, reachable bool) error {
	return b.n.Do(func() error {
		bd := b.present[uniqueID]
		if bd == nil {
			return ErrUnknown
		}
		bd.Info.SetReachable(reachable)
		return nil
	})
}

// Endpoint returns the endpoint number of a device seen now or before.
func (b *Bridge) Endpoint(uniqueID string) (id uint16, ok bool) {
	_ = b.n.Do(func() error {
		if r := b.known[uniqueID]; r != nil {
			id, ok = r.EP, true
		}
		return nil
	})
	return id, ok
}

// Devices returns the UniqueIDs of the exposed devices, sorted.
func (b *Bridge) Devices() []string {
	var out []string
	_ = b.n.Do(func() error {
		for uid := range b.present {
			out = append(out, uid)
		}
		return nil
	})
	slices.Sort(out)
	return out
}

// AggregatorEndpoint returns the Aggregator's endpoint number.
func (b *Bridge) AggregatorEndpoint() uint16 { return b.agg }

// aggregator is the Aggregator endpoint (node.App): its Descriptor only.
type aggregator struct{ b *Bridge }

func (a aggregator) Clusters() []im.Cluster             { return []im.Cluster{a.b.aggDesc} }
func (a aggregator) Stop()                              {}
func (a aggregator) HasDeviceType(dt uint32) bool       { return dt == Aggregator.ID }
func (a aggregator) DeviceTypes() []endpoint.DeviceType { return []endpoint.DeviceType{Aggregator} }

// Bridged is an exposed device (node.App): the application's endpoint with Bridged
// Device Basic Information and a Descriptor that lists it.
type Bridged struct {
	ID       uint16
	UniqueID string
	Info     *bridgedinfo.Server
	ep       *endpoint.Endpoint
	clusters []im.Cluster
}

func newBridged(uid string, e *endpoint.Endpoint, info *bridgedinfo.Server) *Bridged {
	bd := &Bridged{ID: e.ID, UniqueID: uid, Info: info, ep: e}
	d := endpoint.NewDescriptor(e.Env, func() []endpoint.DeviceType { return e.Types }, bd.Clusters, nil)
	bd.clusters = []im.Cluster{d, info}
	for _, c := range e.Clusters() {
		if c.Info().ID != desc.ID { // the endpoint's own Descriptor would not list Bridged Device Basic Information
			bd.clusters = append(bd.clusters, gated{c, info.Reachable})
		}
	}
	slices.SortStableFunc(bd.clusters, func(a, b im.Cluster) int { return int(a.Info().ID) - int(b.Info().ID) })
	return bd
}

func (bd *Bridged) Clusters() []im.Cluster             { return bd.clusters }
func (bd *Bridged) Stop()                              { bd.ep.Stop() }
func (bd *Bridged) HasDeviceType(dt uint32) bool       { return bd.ep.HasDeviceType(dt) }
func (bd *Bridged) DeviceTypes() []endpoint.DeviceType { return bd.ep.Types }

// Endpoint returns the application's endpoint.
func (bd *Bridged) Endpoint() *endpoint.Endpoint { return bd.ep }

// SetReachable reports reachability from the application; safe from any goroutine (also the loop).
func (bd *Bridged) SetReachable(reachable bool) error { return bd.Info.Report(reachable) }

// gated refuses the commands and attribute writes of a device the bridge cannot reach:
// FAILURE at once, nothing reaches the application (as connectedhomeip bridge-app's
// emberAfExternalAttributeWriteCallback; see CONFORMANCE.md). Reads pass.
type gated struct {
	im.Cluster
	reachable func() bool
}

func (g gated) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	if !g.reachable() {
		return im.Response{}, im.Failure
	}
	return g.Cluster.Invoke(ctx, cmd, r)
}

func (g gated) Write(ctx *im.Context, attr uint32, op im.ListOp, r *tlv.Reader) error {
	if !g.reachable() {
		return im.Failure
	}
	return g.Cluster.Write(ctx, attr, op, r)
}

// MarksDirty and RemoveFabric pass the optional interfaces of the server through.
func (g gated) MarksDirty() bool {
	d, ok := g.Cluster.(im.DirtyReporter)
	return ok && d.MarksDirty()
}

func (g gated) RemoveFabric(fabric uint8) {
	if r, ok := g.Cluster.(interface{ RemoveFabric(uint8) }); ok {
		r.RemoveFabric(fabric)
	}
}

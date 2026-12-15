package fabric

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// Fabric index range (spec 7.5.2: fabric-idx 1..254; 0 means no fabric).
const (
	MinIndex = 1
	MaxIndex = 254
)

// DefaultMaxFabrics is the table size when Config.MaxFabrics is 0, as CHIP_CONFIG_MAX_FABRICS
// (spec 11.18.5.3: SupportedFabrics is at least 5).
const DefaultMaxFabrics = 16

// MaxLabelLength is the longest fabric label in bytes (spec 11.18.4.5).
const MaxLabelLength = 32

// Errors of the fabric table.
var (
	ErrFull        = errors.New("fabric: no room for another fabric")
	ErrExists      = errors.New("fabric: a fabric with this root public key and fabric ID exists")
	ErrIndex       = errors.New("fabric: fabric index out of range")
	ErrIndexInUse  = errors.New("fabric: fabric index in use")
	ErrNotFound    = errors.New("fabric: no such fabric")
	ErrKeyMismatch = errors.New("fabric: operational key does not match the NOC")
	ErrLabel       = errors.New("fabric: label longer than 32 bytes")
	ErrIPK         = errors.New("fabric: invalid IPK epoch keys")
	ErrNoIPK       = errors.New("fabric: no IPK")
	ErrTime        = errors.New("fabric: Last Known Good Time before the build time or a certificate's not-before")
	ErrPending     = errors.New("fabric: a fabric is already pending")
	ErrNoPending   = errors.New("fabric: no pending fabric")
)

// Fabric is one fabric of the table. Its identity is the root public key with the fabric ID.
type Fabric struct {
	index      uint8
	vendorID   uint16
	label      string
	rcac, icac []byte // Matter TLV; icac nil when absent
	noc        []byte
	op         *cert.Operational
	compressed uint64
	key        *mcrypto.PrivateKey
	ipk        []EpochKey // sorted by StartTime
	ops        [][]byte   // operational IPKs of ipk, derived on first use
}

// operationalIPKs returns the operational group keys of the IPK epoch keys (4.17.2), cached.
func (f *Fabric) operationalIPKs() [][]byte {
	if f.ops == nil {
		for _, k := range f.ipk {
			if op, err := OperationalGroupKey(k.Key, f.compressed); err == nil {
				f.ops = append(f.ops, op)
			}
		}
	}
	return f.ops
}

// Index returns the fabric index.
func (f *Fabric) Index() uint8 { return f.index }

// VendorID returns the admin vendor ID given when the fabric was added.
func (f *Fabric) VendorID() uint16 { return f.vendorID }

// Label returns the fabric label.
func (f *Fabric) Label() string { return f.label }

// FabricID returns the fabric ID from the NOC.
func (f *Fabric) FabricID() uint64 { return f.op.FabricID }

// NodeID returns this node's operational node ID on the fabric.
func (f *Fabric) NodeID() uint64 { return f.op.NodeID }

// CATs returns the CASE Authenticated Tags of this node's NOC.
func (f *Fabric) CATs() []uint32 { return slices.Clone(f.op.CATs) }

// RootPublicKey returns the RCAC public key.
func (f *Fabric) RootPublicKey() []byte { return bytes.Clone(f.op.RootPublicKey) }

// CompressedID returns the compressed fabric identifier (4.3.2.2).
func (f *Fabric) CompressedID() uint64 { return f.compressed }

// RCAC, ICAC and NOC return the certificates in Matter TLV form; ICAC is nil when absent.
func (f *Fabric) RCAC() []byte { return bytes.Clone(f.rcac) }
func (f *Fabric) ICAC() []byte { return bytes.Clone(f.icac) }
func (f *Fabric) NOC() []byte  { return bytes.Clone(f.noc) }

// Sign signs msg with the fabric's operational key (Crypto_Sign, 3.5.3.1).
func (f *Fabric) Sign(msg []byte) ([]byte, error) { return f.key.Sign(msg) }

// IPK returns the operational IPK an initiator uses (4.14.2.6.1).
func (f *Fabric) IPK() ([]byte, error) {
	if len(f.ipk) == 0 {
		return nil, ErrNoIPK
	}
	return OperationalGroupKey(f.ipk[initiatorIPKIndex(len(f.ipk))].Key, f.compressed)
}

// Config configures a Table.
type Config struct {
	// Store keeps the fabrics; File stores write keys 0600. Required.
	Store storage.Store
	// BuildTime is the firmware build time, the initial Last Known Good Time (3.5.6.1). Without
	// it and without Now, expiry is not checked until a fabric's not-before raises that time.
	BuildTime time.Time
	// Now returns a trusted real time when the node has one (3.5.6); nil means none.
	Now func() (time.Time, bool)
	// Policy overrides the certificate validity policy of VerifyOptions.
	Policy cert.ValidityPolicy
	// MaxFabrics caps the table; 0 means DefaultMaxFabrics.
	MaxFabrics int
	// PermitColliding allows two fabrics with the same root and fabric ID (CHIP's
	// PermitCollidingFabrics, for controllers holding several identities).
	PermitColliding bool
}

// Table holds a node's fabrics.
type Table struct {
	cfg     Config
	fabrics map[uint8]*Fabric
	next    uint8 // next index to try
	lkgt    uint32
	build   uint32
	pending *Fabric
	hooks   []hook
	hookID  int
}

type hook struct {
	id int
	f  func(*Fabric)
}

// New loads the table from cfg.Store. A stored fabric that does not load is an error.
func New(cfg Config) (*Table, error) {
	if cfg.Store == nil {
		return nil, errors.New("fabric: Store is required")
	}
	if cfg.MaxFabrics <= 0 {
		cfg.MaxFabrics = DefaultMaxFabrics
	}
	cfg.MaxFabrics = min(cfg.MaxFabrics, MaxIndex)
	t := &Table{cfg: cfg, fabrics: map[uint8]*Fabric{}, next: MinIndex}
	if !cfg.BuildTime.IsZero() {
		t.build, _ = cert.ToEpoch(cfg.BuildTime)
	}
	if err := t.load(); err != nil {
		return nil, err
	}
	return t, nil
}

// Len returns the number of fabrics.
func (t *Table) Len() int { return len(t.fabrics) }

// Get returns the fabric with this index, or nil.
func (t *Table) Get(index uint8) *Fabric { return t.fabrics[index] }

// All returns the fabrics in index order.
func (t *Table) All() []*Fabric {
	out := make([]*Fabric, 0, len(t.fabrics))
	for i := MinIndex; i <= MaxIndex; i++ {
		if f := t.fabrics[uint8(i)]; f != nil {
			out = append(out, f)
		}
	}
	return out
}

// Find returns the first fabric (in index order) with this root public key and fabric ID.
func (t *Table) Find(rootPublicKey []byte, fabricID uint64) *Fabric {
	for _, f := range t.All() {
		if f.op.FabricID == fabricID && bytes.Equal(f.op.RootPublicKey, rootPublicKey) {
			return f
		}
	}
	return nil
}

// FindIdentity returns the fabric with this root public key, fabric ID and node ID.
func (t *Table) FindIdentity(rootPublicKey []byte, fabricID, nodeID uint64) *Fabric {
	for _, f := range t.All() {
		if f.op.FabricID == fabricID && f.op.NodeID == nodeID && bytes.Equal(f.op.RootPublicKey, rootPublicKey) {
			return f
		}
	}
	return nil
}

// NewFabric is what Add needs: the chain in Matter TLV form, the operational key whose public
// key is in the NOC, and the AddNOC fields (11.18.6.8).
type NewFabric struct {
	RCAC, ICAC, NOC []byte // ICAC may be nil
	Key             *mcrypto.PrivateKey
	VendorID        uint16
	IPK             []byte // IPKValue: the epoch key of group key set 0; nil for none yet
	Label           string
	Index           uint8 // 0: the next free index
}

// Add adds a fabric and commits it at once: AddPending followed by Commit.
func (t *Table) Add(n NewFabric) (*Fabric, error) {
	f, err := t.AddPending(n)
	if err != nil {
		return nil, err
	}
	if err := t.Commit(); err != nil {
		return nil, err
	}
	return f, nil
}

// AddPending validates the chain (with VerifyOptions), checks the key and uniqueness and adds
// the fabric in memory only, usable for CASE, until Commit persists it or Revert drops it (the
// fail-safe of AddNOC, 11.10.7.2, 11.18.6.8). One fabric can be pending at a time.
func (t *Table) AddPending(n NewFabric) (*Fabric, error) {
	if t.pending != nil {
		return nil, ErrPending
	}
	if len(n.Label) > MaxLabelLength {
		return nil, ErrLabel
	}
	if len(t.fabrics) >= t.cfg.MaxFabrics {
		return nil, ErrFull
	}
	idx := n.Index
	switch {
	case idx == 0:
		var ok bool
		if idx, ok = t.free(); !ok {
			return nil, ErrFull
		}
	case idx > MaxIndex:
		return nil, ErrIndex
	case t.fabrics[idx] != nil:
		return nil, ErrIndexInUse
	}
	if n.Key == nil {
		return nil, ErrKeyMismatch
	}
	f, err := newFabric(n.RCAC, n.ICAC, n.NOC, t.VerifyOptions())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(f.op.PublicKey, n.Key.PublicKey()) {
		return nil, ErrKeyMismatch
	}
	if !t.cfg.PermitColliding && t.Find(f.op.RootPublicKey, f.op.FabricID) != nil {
		return nil, ErrExists
	}
	if n.IPK != nil {
		if f.ipk, err = checkIPK([]EpochKey{{Key: n.IPK}}); err != nil {
			return nil, err
		}
	}
	f.index, f.vendorID, f.label, f.key = idx, n.VendorID, n.Label, n.Key
	t.fabrics[idx], t.pending = f, f
	return f, nil
}

// Pending returns the fabric added by AddPending and not yet committed, or nil.
func (t *Table) Pending() *Fabric { return t.pending }

// Commit persists the pending fabric and only then moves Last Known Good Time to the latest
// not-before of its chain (3.5.6.1), so a reverted AddNOC cannot move it.
func (t *Table) Commit() error {
	f := t.pending
	if f == nil {
		return ErrNoPending
	}
	if err := t.save(f); err != nil {
		_ = t.erase(f.index) // best effort; the index does not list it
		return err
	}
	t.pending = nil
	next := t.next
	t.next = nextIndex(f.index)
	if err := t.saveIndex(); err != nil {
		t.pending, t.next = f, next
		_ = t.erase(f.index) // best effort; the index does not list it
		return err
	}
	return t.raiseLKGT(notBefore(f))
}

// Revert drops the pending fabric; Last Known Good Time and storage are as before AddPending.
func (t *Table) Revert() {
	f := t.pending
	if f == nil {
		return
	}
	t.pending = nil
	delete(t.fabrics, f.index)
	_ = t.erase(f.index) // labels or IPKs set while pending; nothing lists them
	t.removed(f)
}

// OnRemove registers f to be told about each fabric removed or reverted, after it is gone from
// the table: the node closes its sessions and drops its resumption records there. The returned
// function unregisters it.
func (t *Table) OnRemove(f func(*Fabric)) (unregister func()) {
	t.hookID++
	id := t.hookID
	t.hooks = append(t.hooks, hook{id, f})
	return func() {
		t.hooks = slices.DeleteFunc(t.hooks, func(h hook) bool { return h.id == id })
	}
}

func (t *Table) removed(f *Fabric) {
	for _, h := range slices.Clone(t.hooks) {
		h.f(f)
	}
}

// Remove deletes a fabric and its keys (a pending one is reverted) and tells the OnRemove hooks.
func (t *Table) Remove(index uint8) error {
	f := t.fabrics[index]
	if f == nil {
		return ErrNotFound
	}
	if f == t.pending {
		t.Revert()
		return nil
	}
	delete(t.fabrics, index)
	defer t.removed(f)
	if err := t.saveIndex(); err != nil {
		return err
	}
	return t.erase(index)
}

// SetLabel changes a fabric's label (11.18.6.11; label uniqueness is the cluster's check).
func (t *Table) SetLabel(index uint8, label string) error {
	f := t.fabrics[index]
	if f == nil {
		return ErrNotFound
	}
	if len(label) > MaxLabelLength {
		return ErrLabel
	}
	old := f.label
	f.label = label
	if err := t.saveMeta(f); err != nil {
		f.label = old
		return err
	}
	return nil
}

// SetIPK replaces the IPK epoch keys of a fabric (group key set 0, 4.14.2.6.1), 1 to 3 keys.
func (t *Table) SetIPK(index uint8, keys []EpochKey) error {
	f := t.fabrics[index]
	if f == nil {
		return ErrNotFound
	}
	ipk, err := checkIPK(keys)
	if err != nil {
		return err
	}
	old := f.ipk
	f.ipk, f.ops = ipk, nil
	if err := t.saveMeta(f); err != nil {
		f.ipk = old
		return err
	}
	return nil
}

func checkIPK(keys []EpochKey) ([]EpochKey, error) {
	if len(keys) == 0 || len(keys) > MaxEpochKeys {
		return nil, ErrIPK
	}
	out := make([]EpochKey, len(keys))
	for i, k := range keys {
		if len(k.Key) != EpochKeySize {
			return nil, ErrIPK
		}
		out[i] = EpochKey{StartTime: k.StartTime, Key: bytes.Clone(k.Key)}
	}
	slices.SortStableFunc(out, func(a, b EpochKey) int {
		switch {
		case a.StartTime < b.StartTime:
			return -1
		case a.StartTime > b.StartTime:
			return 1
		}
		return 0
	})
	return out, nil
}

// MatchDestination finds the fabric and operational IPK whose destination identifier for
// initiatorRandom equals dest (4.14.2.3, Validate Sigma1 Destination ID): every fabric,
// every epoch key of its IPK set.
func (t *Table) MatchDestination(dest, initiatorRandom []byte) (*Fabric, []byte) {
	for _, f := range t.All() {
		for _, ipk := range f.operationalIPKs() {
			if equalID(DestinationID(ipk, initiatorRandom, f.op.RootPublicKey, f.op.FabricID, f.op.NodeID), dest) {
				return f, bytes.Clone(ipk)
			}
		}
	}
	return nil, nil
}

// VerifyPeer validates a peer's NOC (and ICAC) against the fabric's RCAC with VerifyOptions
// (4.14.2.3, Crypto_VerifyChain); the caller compares the fabric and node IDs.
func (t *Table) VerifyPeer(f *Fabric, noc, icac []byte) (*cert.Operational, error) {
	n, err := cert.ParseTLV(noc)
	if err != nil {
		return nil, err
	}
	var i *cert.Cert
	if icac != nil {
		if i, err = cert.ParseTLV(icac); err != nil {
			return nil, err
		}
	}
	return cert.VerifyOperational(f.op.RCAC, i, n, t.VerifyOptions())
}

// newFabric parses and validates a chain; the RCAC is the trust anchor.
func newFabric(rcac, icac, noc []byte, opts cert.VerifyOptions) (*Fabric, error) {
	r, err := cert.ParseTLV(rcac)
	if err != nil {
		return nil, fmt.Errorf("RCAC: %w", err)
	}
	var i *cert.Cert
	if icac != nil {
		if i, err = cert.ParseTLV(icac); err != nil {
			return nil, fmt.Errorf("ICAC: %w", err)
		}
	}
	n, err := cert.ParseTLV(noc)
	if err != nil {
		return nil, fmt.Errorf("NOC: %w", err)
	}
	op, err := cert.VerifyOperational(r, i, n, opts)
	if err != nil {
		return nil, err
	}
	f := &Fabric{rcac: bytes.Clone(rcac), icac: bytes.Clone(icac), noc: bytes.Clone(noc), op: op}
	if f.compressed, err = CompressedID(op.RootPublicKey, op.FabricID); err != nil {
		return nil, err
	}
	return f, nil
}

// free returns the next unused index from t.next on, wrapping (CHIP's UpdateNextAvailableFabricIndex).
func (t *Table) free() (uint8, bool) {
	i := t.next
	for range MaxIndex {
		if t.fabrics[i] == nil {
			return i, true
		}
		i = nextIndex(i)
	}
	return 0, false
}

func nextIndex(i uint8) uint8 {
	if i >= MaxIndex {
		return MinIndex
	}
	return i + 1
}

func notBefore(f *Fabric) uint32 {
	nb := max(f.op.RCAC.NotBefore, f.op.NOC.NotBefore)
	if f.op.ICAC != nil {
		nb = max(nb, f.op.ICAC.NotBefore)
	}
	return nb
}

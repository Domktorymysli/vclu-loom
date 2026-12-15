package access

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Limits of the Access Control cluster attributes (9.10.6.3-5 give minimums 4, 3, 4).
const (
	DefaultSubjectsPerEntry = 4
	DefaultTargetsPerEntry  = 3
	DefaultEntriesPerFabric = 4
)

// Config configures a Table.
type Config struct {
	// Store keeps the entries, one record per fabric; nil keeps them in memory only.
	Store storage.Store
	// DeviceTypes resolves targets by device type; nil matches none.
	DeviceTypes DeviceTypes
	// Limits; 0 means the defaults.
	SubjectsPerEntry, TargetsPerEntry, EntriesPerFabric int
}

// Table holds the Access Control List of a node: entries in order, each scoped to a fabric.
type Table struct {
	cfg     Config
	entries []Entry
	// OnChange is told about each fabric whose entries changed.
	OnChange func(fabric uint8)
}

// NewTable loads the entries of every fabric from cfg.Store.
func NewTable(cfg Config) (*Table, error) {
	if cfg.SubjectsPerEntry == 0 {
		cfg.SubjectsPerEntry = DefaultSubjectsPerEntry
	}
	if cfg.TargetsPerEntry == 0 {
		cfg.TargetsPerEntry = DefaultTargetsPerEntry
	}
	if cfg.EntriesPerFabric == 0 {
		cfg.EntriesPerFabric = DefaultEntriesPerFabric
	}
	t := &Table{cfg: cfg}
	if cfg.Store == nil {
		return t, nil
	}
	keys, err := cfg.Store.Keys()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		var f uint8
		if n, _ := fmt.Sscanf(k, "acl-%d", &f); n != 1 || k != recordKey(f) {
			continue
		}
		b, err := cfg.Store.Get(k)
		if err != nil {
			return nil, err
		}
		es, err := decodeRecord(f, b)
		if err != nil {
			return nil, fmt.Errorf("access: record %s: %w", k, err)
		}
		t.entries = append(t.entries, es...)
	}
	return t, nil
}

// Config returns the limits in use.
func (t *Table) Limits() (subjects, targets, entries int) {
	return t.cfg.SubjectsPerEntry, t.cfg.TargetsPerEntry, t.cfg.EntriesPerFabric
}

// Check runs the privilege granting algorithm over the table (6.6.6.2).
func (t *Table) Check(sd SubjectDescriptor, p RequestPath, want Privilege) bool {
	return Check(t.entries, sd, p, want, t.cfg.DeviceTypes)
}

// Entries returns all entries in order.
func (t *Table) Entries() []Entry {
	out := make([]Entry, len(t.entries))
	for i, e := range t.entries {
		out[i] = e.clone()
	}
	return out
}

// Fabric returns the entries of one fabric in order (the fabric-filtered list).
func (t *Table) Fabric(fabric uint8) []Entry {
	var out []Entry
	for _, e := range t.entries {
		if e.FabricIndex == fabric {
			out = append(out, e.clone())
		}
	}
	return out
}

func (t *Table) check(e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if len(e.Subjects) > t.cfg.SubjectsPerEntry || len(e.Targets) > t.cfg.TargetsPerEntry {
		return ErrInvalidEntry
	}
	return nil
}

// Create appends an entry and returns its index among its fabric's entries.
func (t *Table) Create(e Entry) (int, error) {
	if err := t.check(e); err != nil {
		return 0, err
	}
	n := len(t.Fabric(e.FabricIndex))
	if n >= t.cfg.EntriesPerFabric {
		return 0, ErrFull
	}
	t.entries = append(t.entries, e.clone())
	return n, t.save(e.FabricIndex)
}

// pos returns the position in the table of a fabric's i-th entry, or -1.
func (t *Table) pos(fabric uint8, i int) int {
	for p, e := range t.entries {
		if e.FabricIndex == fabric {
			if i == 0 {
				return p
			}
			i--
		}
	}
	return -1
}

// Read returns a fabric's i-th entry.
func (t *Table) Read(fabric uint8, i int) (Entry, error) {
	p := t.pos(fabric, i)
	if p < 0 || i < 0 {
		return Entry{}, ErrIndex
	}
	return t.entries[p].clone(), nil
}

// Update replaces a fabric's i-th entry; the new entry keeps that fabric.
func (t *Table) Update(fabric uint8, i int, e Entry) error {
	p := t.pos(fabric, i)
	if p < 0 || i < 0 || e.FabricIndex != fabric {
		return ErrIndex
	}
	if err := t.check(e); err != nil {
		return err
	}
	t.entries[p] = e.clone()
	return t.save(fabric)
}

// Delete removes a fabric's i-th entry.
func (t *Table) Delete(fabric uint8, i int) error {
	p := t.pos(fabric, i)
	if p < 0 || i < 0 {
		return ErrIndex
	}
	t.entries = slices.Delete(t.entries, p, p+1)
	return t.save(fabric)
}

// Replace sets all entries of a fabric at once (an ACL attribute write, 9.10.6.1):
// either every entry is valid and stored, or nothing changes.
func (t *Table) Replace(fabric uint8, es []Entry) error {
	if len(es) > t.cfg.EntriesPerFabric {
		return ErrFull
	}
	for _, e := range es {
		if e.FabricIndex != fabric {
			return ErrInvalidEntry
		}
		if err := t.check(e); err != nil {
			return err
		}
	}
	old := t.entries
	t.entries = slices.DeleteFunc(slices.Clone(t.entries), func(e Entry) bool { return e.FabricIndex == fabric })
	for _, e := range es {
		t.entries = append(t.entries, e.clone())
	}
	if err := t.save(fabric); err != nil {
		t.entries = old
		return err
	}
	return nil
}

// RemoveFabric deletes every entry of a fabric (RemoveFabric, fail-safe revert).
func (t *Table) RemoveFabric(fabric uint8) error {
	t.entries = slices.DeleteFunc(t.entries, func(e Entry) bool { return e.FabricIndex == fabric })
	return t.save(fabric)
}

func recordKey(fabric uint8) string { return fmt.Sprintf("acl-%d", fabric) }

func (t *Table) save(fabric uint8) error {
	if t.OnChange != nil {
		defer t.OnChange(fabric)
	}
	if t.cfg.Store == nil {
		return nil
	}
	es := t.Fabric(fabric)
	if len(es) == 0 {
		return t.cfg.Store.Delete(recordKey(fabric))
	}
	b, err := encodeRecord(es)
	if err != nil {
		return err
	}
	return t.cfg.Store.Set(recordKey(fabric), b)
}

// ToStruct converts an entry to the cluster's AccessControlEntryStruct (9.10.5.5).
func (e Entry) ToStruct() accesscontrol.AccessControlEntryStruct {
	s := accesscontrol.AccessControlEntryStruct{
		Privilege:   accesscontrol.AccessControlEntryPrivilegeEnum(e.Privilege),
		AuthMode:    accesscontrol.AccessControlEntryAuthModeEnum(e.AuthMode),
		FabricIndex: dm.FabricIndex(e.FabricIndex),
	}
	if len(e.Subjects) > 0 {
		subjects := make([]dm.SubjectID, len(e.Subjects))
		for i, v := range e.Subjects {
			if e.AuthMode == Group && v&^0xFFFF == groupPrefix {
				v &= 0xFFFF // the attribute carries the Group ID (CHIP AclStorage Convert)
			}
			subjects[i] = dm.SubjectID(v)
		}
		s.Subjects = dm.NonNull(subjects)
	}
	if len(e.Targets) > 0 {
		targets := make([]accesscontrol.AccessControlTargetStruct, len(e.Targets))
		for i, t := range e.Targets {
			if v, ok := t.Cluster.Get(); ok {
				targets[i].Cluster = dm.NonNull(dm.ClusterID(v))
			}
			if v, ok := t.Endpoint.Get(); ok {
				targets[i].Endpoint = dm.NonNull(dm.EndpointNo(v))
			}
			if v, ok := t.DeviceType.Get(); ok {
				targets[i].DeviceType = dm.NonNull(dm.DevtypeID(v))
			}
		}
		s.Targets = dm.NonNull(targets)
	}
	return s
}

// FromStruct converts an AccessControlEntryStruct into an entry of fabric (the accessing
// fabric of a write, 7.13); null and empty lists are both wildcards (9.10.5.5).
func FromStruct(s accesscontrol.AccessControlEntryStruct, fabric uint8) Entry {
	e := Entry{FabricIndex: fabric, Privilege: Privilege(s.Privilege), AuthMode: AuthMode(s.AuthMode)}
	if subjects, ok := s.Subjects.Get(); ok {
		for _, v := range subjects {
			if e.AuthMode == Group && v <= 0xFFFF {
				v = dm.SubjectID(GroupSubject(uint16(v)))
			}
			e.Subjects = append(e.Subjects, uint64(v))
		}
	}
	if targets, ok := s.Targets.Get(); ok {
		for _, t := range targets {
			var x Target
			if v, ok := t.Cluster.Get(); ok {
				x.Cluster = dm.Some(uint32(v))
			}
			if v, ok := t.Endpoint.Get(); ok {
				x.Endpoint = dm.Some(uint16(v))
			}
			if v, ok := t.DeviceType.Get(); ok {
				x.DeviceType = dm.Some(uint32(v))
			}
			e.Targets = append(e.Targets, x)
		}
	}
	return e
}

func encodeRecord(es []Entry) ([]byte, error) {
	w := tlv.NewWriter()
	w.StartArray(tlv.Anonymous())
	for _, e := range es {
		s := e.ToStruct()
		if err := s.EncodeTLV(w, tlv.Anonymous()); err != nil {
			return nil, err
		}
	}
	w.End()
	return w.Bytes()
}

func decodeRecord(fabric uint8, b []byte) ([]Entry, error) {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil || r.Kind() != tlv.KindArray {
		return nil, errors.New("not an array")
	}
	if err := r.Enter(); err != nil {
		return nil, err
	}
	var out []Entry
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		var s accesscontrol.AccessControlEntryStruct
		if err := s.DecodeTLV(r); err != nil {
			return nil, err
		}
		e := FromStruct(s, fabric)
		if err := e.Validate(); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, r.Exit()
}

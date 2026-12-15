package fabric

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Storage keys. The index is written last on Add and first on Remove, so it is the commit
// marker: files of an index it does not list are leftovers and get overwritten.
const (
	keyIndex = "fabric-index"
	keyLKGT  = "fabric-lkgt"
)

func fabricKey(index uint8, part string) string { return fmt.Sprintf("fabric-%02x-%s", index, part) }

var parts = []string{"rcac", "icac", "noc", "key", "meta"}

// ErrCorrupt is returned by New for a stored record that does not decode.
var ErrCorrupt = errors.New("fabric: stored record corrupt")

func (t *Table) save(f *Fabric) error {
	s := t.cfg.Store
	if err := s.Set(fabricKey(f.index, "rcac"), f.rcac); err != nil {
		return err
	}
	if f.icac != nil {
		if err := s.Set(fabricKey(f.index, "icac"), f.icac); err != nil {
			return err
		}
	} else if err := s.Delete(fabricKey(f.index, "icac")); err != nil {
		return err
	}
	if err := s.Set(fabricKey(f.index, "noc"), f.noc); err != nil {
		return err
	}
	k := f.key.Bytes()
	err := s.Set(fabricKey(f.index, "key"), k)
	clear(k)
	if err != nil {
		return err
	}
	return t.saveMeta(f)
}

// meta is {1: vendor ID, 2: label, 3: [ {1: start time, 2: epoch key} ]}.
func (t *Table) saveMeta(f *Fabric) error {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(1), uint64(f.vendorID))
	w.String(tlv.Context(2), f.label)
	w.StartArray(tlv.Context(3))
	for _, k := range f.ipk {
		w.StartStruct(tlv.Anonymous())
		w.Uint(tlv.Context(1), k.StartTime)
		w.OctetString(tlv.Context(2), k.Key)
		w.End()
	}
	w.End()
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	err = t.cfg.Store.Set(fabricKey(f.index, "meta"), b)
	clear(b)
	return err
}

func decodeMeta(b []byte) (vendor uint16, label string, ipk []EpochKey, err error) {
	r := tlv.NewReader(b)
	if err = r.Next(); err != nil {
		return
	}
	if err = dm.EnterStruct(r); err != nil {
		return
	}
	for {
		tag, ok, ferr := dm.NextField(r)
		if ferr != nil {
			return 0, "", nil, ferr
		}
		if !ok {
			break
		}
		switch tag {
		case 1:
			vendor, err = dm.GetUint[uint16](r, 16, false)
		case 2:
			label, err = r.String()
		case 3:
			ipk, err = decodeEpochKeys(r)
		}
		if err != nil {
			return
		}
	}
	if !errors.Is(r.Next(), io.EOF) {
		err = ErrCorrupt
	}
	return
}

func decodeEpochKeys(r *tlv.Reader) ([]EpochKey, error) {
	if err := dm.EnterArray(r); err != nil {
		return nil, err
	}
	var keys []EpochKey
	for {
		if err := r.Next(); errors.Is(err, io.EOF) {
			return keys, r.Exit()
		} else if err != nil {
			return nil, err
		}
		if len(keys) == MaxEpochKeys {
			return nil, ErrIPK
		}
		var k EpochKey
		if err := dm.EnterStruct(r); err != nil {
			return nil, err
		}
		for {
			tag, ok, err := dm.NextField(r)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			switch tag {
			case 1:
				k.StartTime, err = r.Uint()
			case 2:
				k.Key, err = dm.GetBytes(r)
			}
			if err != nil {
				return nil, err
			}
		}
		keys = append(keys, k)
	}
}

// index is {1: next index, 2: [fabric indices]}.
func (t *Table) saveIndex() error {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(1), uint64(t.next))
	w.StartArray(tlv.Context(2))
	for _, f := range t.All() {
		if f != t.pending {
			w.Uint(tlv.Anonymous(), uint64(f.index))
		}
	}
	w.End()
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	return t.cfg.Store.Set(keyIndex, b)
}

func decodeIndex(b []byte) (next uint8, list []uint8, err error) {
	r := tlv.NewReader(b)
	if err = r.Next(); err != nil {
		return
	}
	if err = dm.EnterStruct(r); err != nil {
		return
	}
	for {
		tag, ok, ferr := dm.NextField(r)
		if ferr != nil {
			return 0, nil, ferr
		}
		if !ok {
			break
		}
		switch tag {
		case 1:
			next, err = dm.GetUint[uint8](r, 8, false)
		case 2:
			if err = dm.EnterArray(r); err != nil {
				return
			}
			for {
				if e := r.Next(); errors.Is(e, io.EOF) {
					err = r.Exit()
					break
				} else if e != nil {
					return 0, nil, e
				}
				var i uint8
				if i, err = dm.GetUint[uint8](r, 8, false); err != nil {
					return
				}
				if i < MinIndex || i > MaxIndex || len(list) >= MaxIndex {
					return 0, nil, ErrCorrupt
				}
				list = append(list, i)
			}
		}
		if err != nil {
			return
		}
	}
	if next < MinIndex || next > MaxIndex || !errors.Is(r.Next(), io.EOF) {
		err = ErrCorrupt
	}
	return
}

// erase deletes every file of a fabric index.
func (t *Table) erase(index uint8) error {
	var first error
	for _, p := range parts {
		if err := t.cfg.Store.Delete(fabricKey(index, p)); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (t *Table) load() error {
	if err := t.loadLKGT(); err != nil {
		return err
	}
	b, err := t.cfg.Store.Get(keyIndex)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	next, list, err := decodeIndex(b)
	if err != nil {
		return fmt.Errorf("%w: index: %w", ErrCorrupt, err)
	}
	t.next = next
	for _, idx := range list {
		if t.fabrics[idx] != nil {
			return fmt.Errorf("%w: index %d twice", ErrCorrupt, idx)
		}
		f, err := t.loadFabric(idx)
		if err != nil {
			return fmt.Errorf("%w: fabric %d: %w", ErrCorrupt, idx, err)
		}
		t.fabrics[idx] = f
	}
	return nil
}

func (t *Table) loadFabric(idx uint8) (*Fabric, error) {
	s := t.cfg.Store
	get := func(part string, optional bool) ([]byte, error) {
		b, err := s.Get(fabricKey(idx, part))
		if optional && errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return b, err
	}
	rcac, err := get("rcac", false)
	if err != nil {
		return nil, err
	}
	icac, err := get("icac", true)
	if err != nil {
		return nil, err
	}
	noc, err := get("noc", false)
	if err != nil {
		return nil, err
	}
	// Stored chains were validated when added; expiry is checked where they are used.
	f, err := newFabric(rcac, icac, noc, cert.VerifyOptions{})
	if err != nil {
		return nil, err
	}
	kb, err := get("key", false)
	if err != nil {
		return nil, err
	}
	f.key, err = mcrypto.NewPrivateKey(kb)
	clear(kb)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(f.key.PublicKey(), f.op.PublicKey) {
		return nil, ErrKeyMismatch
	}
	mb, err := get("meta", false)
	if err != nil {
		return nil, err
	}
	var ipk []EpochKey
	f.vendorID, f.label, ipk, err = decodeMeta(mb)
	clear(mb)
	if err != nil {
		return nil, err
	}
	if len(f.label) > MaxLabelLength {
		return nil, ErrLabel
	}
	if len(ipk) > 0 {
		if f.ipk, err = checkIPK(ipk); err != nil {
			return nil, err
		}
	}
	f.index = idx
	return f, nil
}

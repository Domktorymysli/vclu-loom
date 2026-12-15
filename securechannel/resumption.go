package securechannel

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// ResumptionRecord is the Session Resumption State of 4.14.2.2: what both peers keep from a
// CASE session to resume it.
type ResumptionRecord struct {
	FabricIndex uint8
	// RootPublicKey and FabricID name the fabric the index referred to when the record was
	// made; an index reused by another fabric does not match (fabric.Table.Remove reuses none).
	RootPublicKey []byte
	FabricID      uint64
	PeerNodeID    uint64
	ResumptionID  []byte // ResumptionIDSize bytes
	SharedSecret  []byte // the ECDH SharedSecret of the session
	PeerCATs      []uint32
}

// boundTo reports whether the record belongs to fabric f: same index, root public key and fabric ID.
func (r *ResumptionRecord) boundTo(f *fabric.Fabric) bool {
	return f != nil && f.Index() == r.FabricIndex && f.FabricID() == r.FabricID && bytes.Equal(f.RootPublicKey(), r.RootPublicKey)
}

// Wipe clears the shared secret.
func (r *ResumptionRecord) Wipe() { clear(r.SharedSecret) }

// ErrNoResumption is returned when no record matches.
var ErrNoResumption = errors.New("securechannel: no resumption record")

// ResumptionStore keeps resumption records, at most one per peer. Returned records are copies.
type ResumptionStore interface {
	FindByPeer(fabricIndex uint8, peerNodeID uint64) (ResumptionRecord, error)
	FindByID(resumptionID []byte) (ResumptionRecord, error)
	Save(r ResumptionRecord) error
	Delete(fabricIndex uint8, peerNodeID uint64) error
	DeleteFabric(fabricIndex uint8) error
}

// DefaultResumptionRecords is CHIP_CONFIG_CASE_SESSION_RESUME_CACHE_SIZE: 3 per fabric for 16.
const DefaultResumptionRecords = 48

// StoreResumption keeps records in a storage.Store, laid out as CHIP's
// SimpleSessionResumptionStorage: a state per peer, a link per resumption ID and an index of
// peers in save order. When full, the oldest saved peer is dropped.
type StoreResumption struct {
	s   storage.Store
	max int
}

// NewStoreResumption returns a store over s holding at most max records (0: the default).
func NewStoreResumption(s storage.Store, max int) *StoreResumption {
	if max <= 0 {
		max = DefaultResumptionRecords
	}
	return &StoreResumption{s: s, max: max}
}

// NewMemoryResumption keeps records in memory only.
func NewMemoryResumption(max int) *StoreResumption {
	return NewStoreResumption(storage.NewMemory(), max)
}

type peerKey struct {
	fabric uint8
	node   uint64
}

const keyResumptionIndex = "case-resume-index"

// maxResumptionIndex bounds a stored index read back, whatever max it was written with.
const maxResumptionIndex = 1024

func stateKey(p peerKey) string { return fmt.Sprintf("case-resume-s-%02x-%016x", p.fabric, p.node) }
func linkKey(id []byte) string  { return "case-resume-l-" + hex.EncodeToString(id) }

// FindByPeer returns the record of a peer.
func (r *StoreResumption) FindByPeer(fabricIndex uint8, peerNodeID uint64) (ResumptionRecord, error) {
	return r.loadState(peerKey{fabricIndex, peerNodeID})
}

// FindByID returns the record with this resumption ID.
func (r *StoreResumption) FindByID(id []byte) (ResumptionRecord, error) {
	if len(id) != ResumptionIDSize {
		return ResumptionRecord{}, ErrNoResumption
	}
	p, err := r.loadLink(id)
	if err != nil {
		return ResumptionRecord{}, err
	}
	rec, err := r.loadState(p)
	if err != nil {
		return ResumptionRecord{}, err
	}
	if !bytes.Equal(rec.ResumptionID, id) {
		rec.Wipe()
		return ResumptionRecord{}, ErrNoResumption
	}
	return rec, nil
}

// Save stores a record, replacing the peer's previous one (CHIP DefaultSessionResumptionStorage::Save).
func (r *StoreResumption) Save(rec ResumptionRecord) error {
	if len(rec.ResumptionID) != ResumptionIDSize || len(rec.SharedSecret) == 0 || len(rec.PeerCATs) > 3 ||
		len(rec.RootPublicKey) != mcrypto.PublicKeySize {
		return ErrInvalidParameter
	}
	p := peerKey{rec.FabricIndex, rec.PeerNodeID}
	index, err := r.loadIndex()
	if err != nil {
		return err
	}
	if slices.Contains(index, p) {
		if old, err := r.loadState(p); err == nil {
			_ = r.deleteLink(old.ResumptionID) // best effort, as CHIP
			old.Wipe()
		}
		if err := r.saveState(p, rec); err != nil {
			return err
		}
		return r.saveLink(rec.ResumptionID, p)
	}
	if len(index) >= r.max {
		if err := r.Delete(index[0].fabric, index[0].node); err != nil {
			return err
		}
		if index, err = r.loadIndex(); err != nil {
			return err
		}
	}
	if len(index) >= r.max {
		return errors.New("securechannel: resumption index did not shrink")
	}
	if err := r.saveState(p, rec); err != nil {
		return err
	}
	if err := r.saveLink(rec.ResumptionID, p); err != nil {
		return err
	}
	return r.saveIndex(append(index, p))
}

// Delete removes a peer's record.
func (r *StoreResumption) Delete(fabricIndex uint8, peerNodeID uint64) error {
	p := peerKey{fabricIndex, peerNodeID}
	index, err := r.loadIndex()
	if err != nil {
		return err
	}
	if rec, err := r.loadState(p); err == nil {
		_ = r.deleteLink(rec.ResumptionID)
		rec.Wipe()
	}
	if err := r.deleteState(p); err != nil {
		return err
	}
	if i := slices.Index(index, p); i >= 0 {
		return r.saveIndex(slices.Delete(index, i, i+1))
	}
	return nil
}

// DeleteFabric removes every record of a fabric (when the fabric is removed).
func (r *StoreResumption) DeleteFabric(fabricIndex uint8) error {
	index, err := r.loadIndex()
	if err != nil {
		return err
	}
	for _, p := range index {
		if p.fabric == fabricIndex {
			if err := r.Delete(p.fabric, p.node); err != nil {
				return err
			}
		}
	}
	return nil
}

// state is {1: resumption ID, 2: shared secret, 3: [CATs], 4: root public key, 5: fabric ID}.
func (r *StoreResumption) saveState(p peerKey, rec ResumptionRecord) error {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), rec.ResumptionID)
	w.OctetString(tlv.Context(2), rec.SharedSecret)
	w.StartArray(tlv.Context(3))
	for _, c := range rec.PeerCATs {
		w.Uint(tlv.Anonymous(), uint64(c))
	}
	w.End()
	w.OctetString(tlv.Context(4), rec.RootPublicKey)
	w.Uint(tlv.Context(5), rec.FabricID)
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	defer clear(b)
	return r.s.Set(stateKey(p), b)
}

func (r *StoreResumption) loadState(p peerKey) (ResumptionRecord, error) {
	b, err := r.s.Get(stateKey(p))
	if errors.Is(err, storage.ErrNotFound) {
		return ResumptionRecord{}, ErrNoResumption
	}
	if err != nil {
		return ResumptionRecord{}, err
	}
	defer clear(b)
	rec := ResumptionRecord{FabricIndex: p.fabric, PeerNodeID: p.node}
	err = decodeMessage(b, func(rd *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			rec.ResumptionID, err = getBytes(rd, ResumptionIDSize, ResumptionIDSize)
		case 2:
			rec.SharedSecret, err = getBytes(rd, 1, mcrypto.GroupSize)
		case 3:
			rec.PeerCATs, err = readCATs(rd)
		case 4:
			rec.RootPublicKey, err = getBytes(rd, mcrypto.PublicKeySize, mcrypto.PublicKeySize)
		case 5:
			rec.FabricID, err = rd.Uint()
		default:
			return errSkip
		}
		return err
	})
	if err == nil && (rec.ResumptionID == nil || rec.SharedSecret == nil || rec.RootPublicKey == nil) {
		err = errMissing
	}
	if err != nil {
		rec.Wipe()
		return ResumptionRecord{}, err
	}
	return rec, nil
}

func readCATs(r *tlv.Reader) ([]uint32, error) {
	if err := dm.EnterArray(r); err != nil {
		return nil, err
	}
	cats := []uint32{}
	for {
		if err := r.Next(); errors.Is(err, io.EOF) {
			return cats, r.Exit()
		} else if err != nil {
			return nil, err
		}
		if len(cats) == 3 {
			return nil, ErrMalformed
		}
		c, err := dm.GetUint[uint32](r, 32, false)
		if err != nil {
			return nil, err
		}
		cats = append(cats, c)
	}
}

func (r *StoreResumption) deleteState(p peerKey) error { return r.s.Delete(stateKey(p)) }

// link is {1: fabric index, 2: node ID}.
func (r *StoreResumption) saveLink(id []byte, p peerKey) error {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(1), uint64(p.fabric))
	w.Uint(tlv.Context(2), p.node)
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	return r.s.Set(linkKey(id), b)
}

func (r *StoreResumption) loadLink(id []byte) (peerKey, error) {
	b, err := r.s.Get(linkKey(id))
	if errors.Is(err, storage.ErrNotFound) {
		return peerKey{}, ErrNoResumption
	}
	if err != nil {
		return peerKey{}, err
	}
	return decodePeer(b)
}

func decodePeer(b []byte) (peerKey, error) {
	var p peerKey
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			p.fabric, err = dm.GetUint[uint8](r, 8, false)
		case 2:
			p.node, err = r.Uint()
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	if err == nil && seen != 0b110 {
		err = errMissing
	}
	return p, err
}

func (r *StoreResumption) deleteLink(id []byte) error { return r.s.Delete(linkKey(id)) }

// index is [{1: fabric index, 2: node ID}, ...] in save order.
func (r *StoreResumption) saveIndex(index []peerKey) error {
	w := tlv.NewWriter()
	w.StartArray(tlv.Anonymous())
	for _, p := range index {
		w.StartStruct(tlv.Anonymous())
		w.Uint(tlv.Context(1), uint64(p.fabric))
		w.Uint(tlv.Context(2), p.node)
		w.End()
	}
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	return r.s.Set(keyResumptionIndex, b)
}

func (r *StoreResumption) loadIndex() ([]peerKey, error) {
	b, err := r.s.Get(keyResumptionIndex)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rd := tlv.NewReader(b)
	if err := rd.Next(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := dm.EnterArray(rd); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var index []peerKey
	for {
		err := rd.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		if len(index) >= maxResumptionIndex {
			return nil, ErrMalformed
		}
		var p peerKey
		seen := 0
		if err := readStruct(rd, func(rd *tlv.Reader, tag uint32) (err error) {
			switch tag {
			case 1:
				p.fabric, err = dm.GetUint[uint8](rd, 8, false)
			case 2:
				p.node, err = rd.Uint()
			default:
				return errSkip
			}
			seen |= 1 << tag
			return err
		}); err != nil || seen != 0b110 {
			return nil, ErrMalformed
		}
		index = append(index, p)
	}
	if err := rd.Exit(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return index, nil
}

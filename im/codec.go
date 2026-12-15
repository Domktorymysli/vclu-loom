package im

import (
	"errors"
	"io"
	"math"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// ErrMalformed is returned for a message that does not follow its schema (10.6, 10.7).
var ErrMalformed = errors.New("im: malformed message")

// Revision is the InteractionModelRevision this package implements (8.1.1, spec 1.6.1).
const Revision = 13

// revisionTag is the context tag of InteractionModelRevision in every message (10.2.2.2).
const revisionTag = 0xFF

func some[T any](v T) dm.Optional[T] { return dm.Some(v) }

// fields walks the container r is positioned on, which must be of kind k, and
// calls f for each context-tagged member. Other tags are skipped (10.2.2);
// a repeated context tag is malformed (lists allow repeats in TLV, paths do not).
func fields(r *tlv.Reader, k tlv.Kind, f func(tag uint8) error) error {
	if r.Kind() != k {
		return ErrMalformed
	}
	if err := r.Enter(); err != nil {
		return err
	}
	var seen [4]uint64
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		t := r.Tag()
		if t.Kind != tlv.TagContext {
			continue
		}
		n := uint8(t.Number)
		if seen[n/64]&(1<<(n%64)) != 0 {
			return ErrMalformed
		}
		seen[n/64] |= 1 << (n % 64)
		if err := f(n); err != nil {
			return err
		}
	}
	return r.Exit()
}

// array walks the array r is positioned on and calls f on each element.
func array(r *tlv.Reader, f func() error) error {
	if r.Kind() != tlv.KindArray {
		return ErrMalformed
	}
	if err := r.Enter(); err != nil {
		return err
	}
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if err := f(); err != nil {
			return err
		}
	}
	return r.Exit()
}

func getUint(r *tlv.Reader, max uint64) (uint64, error) {
	v, err := r.Uint()
	if err != nil {
		return 0, ErrMalformed
	}
	if v > max {
		return 0, ErrMalformed
	}
	return v, nil
}

func getU8(r *tlv.Reader) (uint8, error) {
	v, err := getUint(r, math.MaxUint8)
	return uint8(v), err
}

func getU16(r *tlv.Reader) (uint16, error) {
	v, err := getUint(r, math.MaxUint16)
	return uint16(v), err
}

func getU32(r *tlv.Reader) (uint32, error) {
	v, err := getUint(r, math.MaxUint32)
	return uint32(v), err
}

func getU64(r *tlv.Reader) (uint64, error) { return getUint(r, math.MaxUint64) }

func getBool(r *tlv.Reader) (bool, error) {
	v, err := r.Bool()
	if err != nil {
		return false, ErrMalformed
	}
	return v, nil
}

func optU16(r *tlv.Reader, o *dm.Optional[uint16]) error {
	v, err := getU16(r)
	*o = some(v)
	return err
}

func optU32(r *tlv.Reader, o *dm.Optional[uint32]) error {
	v, err := getU32(r)
	*o = some(v)
	return err
}

func optU64(r *tlv.Reader, o *dm.Optional[uint64]) error {
	v, err := getU64(r)
	*o = some(v)
	return err
}

// element keeps the element r is on as anonymous-tag TLV bytes (the Data of an
// AttributeDataIB, the CommandFields of a CommandDataIB).
func element(r *tlv.Reader) ([]byte, error) {
	w := tlv.NewWriter()
	if err := w.Copy(tlv.Anonymous(), r); err != nil {
		return nil, ErrMalformed
	}
	return w.Bytes()
}

// putElement writes an element kept by element with tag t.
func putElement(w *tlv.Writer, t tlv.Tag, b []byte) error {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return ErrMalformed
	}
	return w.Copy(t, r)
}

func putOptU16(w *tlv.Writer, tag uint8, o dm.Optional[uint16]) {
	if v, ok := o.Get(); ok {
		w.Uint(tlv.Context(tag), uint64(v))
	}
}

func putOptU32(w *tlv.Writer, tag uint8, o dm.Optional[uint32]) {
	if v, ok := o.Get(); ok {
		w.Uint(tlv.Context(tag), uint64(v))
	}
}

func putOptU64(w *tlv.Writer, tag uint8, o dm.Optional[uint64]) {
	if v, ok := o.Get(); ok {
		w.Uint(tlv.Context(tag), v)
	}
}

// decodeMessage reads b as one anonymous structure and nothing after it (10.7).
func decodeMessage(b []byte, f func(tag uint8, r *tlv.Reader) error) error {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return ErrMalformed
	}
	if r.Tag().Kind != tlv.TagAnonymous {
		return ErrMalformed
	}
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		if tag == revisionTag {
			_, err := getU8(r) // any revision is accepted (8.1.1)
			return err
		}
		return f(tag, r)
	})
	if err != nil {
		return wrap(err)
	}
	if !errors.Is(r.Next(), io.EOF) {
		return ErrMalformed
	}
	return nil
}

// wrap turns codec errors from the tlv layer into ErrMalformed.
func wrap(err error) error {
	if err == nil || errors.Is(err, ErrMalformed) {
		return err
	}
	return errors.Join(ErrMalformed, err)
}

// encodeMessage writes an anonymous structure with body, then InteractionModelRevision.
func encodeMessage(body func(w *tlv.Writer) error) ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	if err := body(w); err != nil {
		return nil, err
	}
	w.Uint(tlv.Context(revisionTag), Revision)
	w.End()
	return w.Bytes()
}

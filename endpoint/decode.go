package endpoint

import (
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Attribute write values: a wrong TLV type is INVALID_DATA_TYPE, a value beyond
// the type's range CONSTRAINT_ERROR (as root's writes; CHIP's decoders differ per type).

// DecodeUint reads an unsigned value up to max.
func DecodeUint(r *tlv.Reader, max uint64) (uint64, error) {
	if r.Kind() != tlv.KindUint {
		return 0, im.InvalidDataType
	}
	v, err := r.Uint()
	if err != nil {
		return 0, im.InvalidDataType
	}
	if v > max {
		return 0, im.ConstraintError
	}
	return v, nil
}

// DecodeNullableUint reads null or an unsigned value up to max; the null marker of
// the type (max+1 for 8 and 16 bits, 7.19.1.3) is refused as out of range.
func DecodeNullableUint(r *tlv.Reader, max uint64) (dm.Nullable[uint64], error) {
	if r.Kind() == tlv.KindNull {
		return dm.Null[uint64](), nil
	}
	v, err := DecodeUint(r, max)
	if err != nil {
		return dm.Null[uint64](), err
	}
	return dm.NonNull(v), nil
}

// PutNullable8 writes a nullable 8-bit value.
func PutNullable8[T ~uint8](w *tlv.Writer, t tlv.Tag, v dm.Nullable[T]) {
	if x, ok := v.Get(); ok {
		w.Uint(t, uint64(x))
	} else {
		w.Null(t)
	}
}

// PutNullable16 writes a nullable 16-bit value.
func PutNullable16(w *tlv.Writer, t tlv.Tag, v dm.Nullable[uint16]) {
	if x, ok := v.Get(); ok {
		w.Uint(t, uint64(x))
	} else {
		w.Null(t)
	}
}

// Stored8 is the stored byte of a nullable 8-bit value (Null8 for null).
func Stored8[T ~uint8](v dm.Nullable[T]) []byte {
	if x, ok := v.Get(); ok {
		return []byte{uint8(x)}
	}
	return []byte{Null8}
}

// Load8 reads a stored nullable 8-bit value; ok is false when nothing usable is stored.
func (b *Base) Load8(attr uint32) (v dm.Nullable[uint8], ok bool) {
	s, found := b.Load(attr)
	if !found || len(s) != 1 {
		return dm.Null[uint8](), false
	}
	if s[0] == Null8 {
		return dm.Null[uint8](), true
	}
	return dm.NonNull(s[0]), true
}

package dm

import (
	"bytes"
	"errors"
	"io"
	"math"
	"strings"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

var (
	// ErrRange: an integer does not fit its data type (spec 7.19.1.3, 7.19.1.4).
	ErrRange = errors.New("dm: value out of range")
	// ErrMissing: a mandatory field is absent (spec 7.4.1).
	ErrMissing = errors.New("dm: mandatory field missing")
)

// FieldError names the struct field an error belongs to.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

// Field wraps err with the field name.
func Field(name string, err error) error { return &FieldError{Field: name, Err: err} }

// MaxUint is the largest usable value of an N-bit unsigned type; a nullable
// type loses the all-ones value (spec 7.19.1.3).
func MaxUint(bits int, nullable bool) uint64 {
	m := uint64(math.MaxUint64) >> (64 - bits)
	if nullable {
		m--
	}
	return m
}

// MinInt is the smallest usable value of an N-bit signed type; a nullable
// type loses the most negative value (spec 7.19.1.4).
func MinInt(bits int, nullable bool) int64 {
	m := int64(math.MinInt64) >> (64 - bits)
	if nullable {
		m++
	}
	return m
}

// MaxInt is the largest value of an N-bit signed type (spec 7.19.1.4).
func MaxInt(bits int) int64 { return int64(math.MaxInt64) >> (64 - bits) }

// Unsigned and Signed are the Go types integer data types map to.
type (
	Unsigned interface {
		~uint8 | ~uint16 | ~uint32 | ~uint64
	}
	Signed interface {
		~int8 | ~int16 | ~int32 | ~int64
	}
)

// PutUint writes an unsigned integer of the given width after a range check.
func PutUint[T Unsigned](w *tlv.Writer, t tlv.Tag, v T, bits int, nullable bool) error {
	if uint64(v) > MaxUint(bits, nullable) {
		return ErrRange
	}
	w.Uint(t, uint64(v))
	return nil
}

// GetUint reads an unsigned integer of the given width (spec 10.3.1).
func GetUint[T Unsigned](r *tlv.Reader, bits int, nullable bool) (T, error) {
	v, err := r.Uint()
	if err != nil {
		return 0, err
	}
	if v > MaxUint(bits, nullable) {
		return 0, ErrRange
	}
	return T(v), nil
}

// PutInt writes a signed integer of the given width after a range check.
func PutInt[T Signed](w *tlv.Writer, t tlv.Tag, v T, bits int, nullable bool) error {
	if int64(v) < MinInt(bits, nullable) || int64(v) > MaxInt(bits) {
		return ErrRange
	}
	w.Int(t, int64(v))
	return nil
}

// GetInt reads a signed integer of the given width (spec 10.3.1).
func GetInt[T Signed](r *tlv.Reader, bits int, nullable bool) (T, error) {
	v, err := r.Int()
	if err != nil {
		return 0, err
	}
	if v < MinInt(bits, nullable) || v > MaxInt(bits) {
		return 0, ErrRange
	}
	return T(v), nil
}

// GetFloat32 reads a single, which must be a 4-byte TLV float (spec 10.3.2).
func GetFloat32(r *tlv.Reader) (float32, error) {
	if r.Kind() != tlv.KindFloat || !r.IsFloat32() {
		return 0, tlv.ErrType
	}
	v, err := r.Float()
	return float32(v), err
}

// GetFloat64 reads a double; a 4-byte float widens exactly and is accepted.
func GetFloat64(r *tlv.Reader) (float64, error) { return r.Float() }

// GetString reads a character string (spec 7.19.2.40). The tlv Reader accepts a
// terminating NUL, which senders SHALL NOT include (spec A.11.2); refusing it here
// keeps decoding and encoding symmetric, since the Writer refuses it too.
func GetString(r *tlv.Reader) (string, error) {
	v, err := r.String()
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(v, "\x00") {
		return "", tlv.ErrInvalid
	}
	return v, nil
}

// GetBytes reads an octet string and copies it out of the input buffer.
func GetBytes(r *tlv.Reader) ([]byte, error) {
	b, err := r.OctetString()
	if err != nil {
		return nil, err
	}
	return bytes.Clone(b), nil
}

// EnterStruct checks that r is on a structure and steps into it.
func EnterStruct(r *tlv.Reader) error {
	if r.Kind() != tlv.KindStruct {
		return tlv.ErrType
	}
	return r.Enter()
}

// NextField moves to the next member with a context tag and returns the tag
// number. Other members are skipped: unknown elements are ignored (spec 7.4.1).
// At the end of the structure it steps out and returns ok == false.
func NextField(r *tlv.Reader) (id uint32, ok bool, err error) {
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			return 0, false, r.Exit()
		}
		if err != nil {
			return 0, false, err
		}
		if t := r.Tag(); t.Kind == tlv.TagContext {
			return t.Number, true, nil
		}
	}
}

// EnterArray checks that r is on an array (a list, spec 10.3.8) and steps into it.
func EnterArray(r *tlv.Reader) error {
	if r.Kind() != tlv.KindArray {
		return tlv.ErrType
	}
	return r.Enter()
}

// NextElem moves to the next list entry; at the end it steps out and returns false.
func NextElem(r *tlv.Reader) (bool, error) {
	err := r.Next()
	if errors.Is(err, io.EOF) {
		return false, r.Exit()
	}
	return err == nil, err
}

// IsNull reports whether r is on a TLV null.
func IsNull(r *tlv.Reader) bool { return r.Kind() == tlv.KindNull }

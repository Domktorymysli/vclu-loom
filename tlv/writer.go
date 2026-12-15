package tlv

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"unicode/utf8"
)

// Writer builds a TLV payload. Errors are sticky: after the first one every
// call is a no-op and Bytes returns it.
type Writer struct {
	buf   []byte
	stack []level
	err   error
}

func NewWriter() *Writer { return &Writer{} }

// Bytes returns the payload, or an error if a write failed or a container is open.
func (w *Writer) Bytes() ([]byte, error) {
	if w.err != nil {
		return nil, w.err
	}
	if len(w.stack) > 0 {
		return nil, ErrUnbalanced
	}
	return w.buf, nil
}

// Err returns the first write error, or nil.
func (w *Writer) Err() error { return w.err }

func (w *Writer) Int(t Tag, v int64) {
	switch {
	case v >= math.MinInt8 && v <= math.MaxInt8:
		w.head(t, typeInt8)
		w.buf = append(w.buf, byte(v))
	case v >= math.MinInt16 && v <= math.MaxInt16:
		w.head(t, typeInt8+1)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, uint16(v))
	case v >= math.MinInt32 && v <= math.MaxInt32:
		w.head(t, typeInt8+2)
		w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(v))
	default:
		w.head(t, typeInt8+3)
		w.buf = binary.LittleEndian.AppendUint64(w.buf, uint64(v))
	}
}

func (w *Writer) Uint(t Tag, v uint64) {
	switch {
	case v <= math.MaxUint8:
		w.head(t, typeUint8)
		w.buf = append(w.buf, byte(v))
	case v <= math.MaxUint16:
		w.head(t, typeUint8+1)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, uint16(v))
	case v <= math.MaxUint32:
		w.head(t, typeUint8+2)
		w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(v))
	default:
		w.head(t, typeUint8+3)
		w.buf = binary.LittleEndian.AppendUint64(w.buf, v)
	}
}

func (w *Writer) Bool(t Tag, v bool) {
	if v {
		w.head(t, typeTrue)
	} else {
		w.head(t, typeFalse)
	}
}

func (w *Writer) Float32(t Tag, v float32) {
	w.head(t, typeFloat32)
	w.buf = binary.LittleEndian.AppendUint32(w.buf, math.Float32bits(v))
}

func (w *Writer) Float64(t Tag, v float64) {
	w.head(t, typeFloat64)
	w.buf = binary.LittleEndian.AppendUint64(w.buf, math.Float64bits(v))
}

// String writes a UTF-8 string; invalid UTF-8 or a terminating NUL is an error (spec A.11.2).
func (w *Writer) String(t Tag, v string) {
	if w.err == nil && (!utf8.ValidString(v) || strings.HasSuffix(v, "\x00")) {
		w.err = ErrInvalid
	}
	w.str(t, typeUTF8Len1, []byte(v))
}

func (w *Writer) OctetString(t Tag, v []byte) { w.str(t, typeBytesLen1, v) }

func (w *Writer) Null(t Tag) { w.head(t, typeNull) }

func (w *Writer) StartStruct(t Tag) { w.open(t, typeStruct, KindStruct) }
func (w *Writer) StartArray(t Tag)  { w.open(t, typeArray, KindArray) }
func (w *Writer) StartList(t Tag)   { w.open(t, typeList, KindList) }

// End closes the innermost open container.
func (w *Writer) End() {
	if w.err != nil {
		return
	}
	if len(w.stack) == 0 {
		w.err = ErrUnbalanced
		return
	}
	w.stack = w.stack[:len(w.stack)-1]
	w.buf = append(w.buf, typeEndOfCont)
}

func (w *Writer) open(t Tag, code byte, k Kind) {
	w.head(t, code)
	if w.err == nil {
		w.stack = append(w.stack, level{kind: k})
	}
}

func (w *Writer) str(t Tag, base byte, v []byte) {
	n := uint64(len(v))
	switch lengthWidth(n) {
	case 1:
		w.head(t, base)
		w.buf = append(w.buf, byte(n))
	case 2:
		w.head(t, base+1)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, uint16(n))
	case 4:
		w.head(t, base+2)
		w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(n))
	default:
		w.head(t, base+3)
		w.buf = binary.LittleEndian.AppendUint64(w.buf, n)
	}
	if w.err == nil {
		w.buf = append(w.buf, v...)
	}
}

// lengthWidth is the smallest length field for n octets (spec A.9).
func lengthWidth(n uint64) int {
	switch {
	case n <= math.MaxUint8:
		return 1
	case n <= math.MaxUint16:
		return 2
	case n <= math.MaxUint32:
		return 4
	}
	return 8
}

// head writes the control byte and tag, after checking the tag fits the container.
func (w *Writer) head(t Tag, code byte) {
	if w.err != nil {
		return
	}
	t = t.canonical()
	if err := checkTag(w.parent(), t); err != nil {
		w.err = err
		return
	}
	if len(w.stack) > 0 && !w.stack[len(w.stack)-1].add(t) {
		w.err = ErrBadTag
		return
	}
	var tc byte
	switch t.Kind {
	case TagAnonymous:
		tc = tcAnonymous
	case TagContext:
		tc = tcContext
	case TagCommonProfile:
		tc = tcCommon2
		if t.Number > math.MaxUint16 {
			tc = tcCommon4
		}
	case TagImplicitProfile:
		tc = tcImplicit2
		if t.Number > math.MaxUint16 {
			tc = tcImplicit4
		}
	case TagFullyQualified:
		tc = tcFullyQual6
		if t.Number > math.MaxUint16 {
			tc = tcFullyQual8
		}
	default:
		w.err = ErrBadTag
		return
	}
	w.buf = append(w.buf, tc|code)
	switch tc {
	case tcContext:
		w.buf = append(w.buf, byte(t.Number))
	case tcCommon2, tcImplicit2:
		w.buf = binary.LittleEndian.AppendUint16(w.buf, uint16(t.Number))
	case tcCommon4, tcImplicit4:
		w.buf = binary.LittleEndian.AppendUint32(w.buf, t.Number)
	case tcFullyQual6:
		w.buf = binary.LittleEndian.AppendUint16(w.buf, t.Vendor)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, t.Profile)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, uint16(t.Number))
	case tcFullyQual8:
		w.buf = binary.LittleEndian.AppendUint16(w.buf, t.Vendor)
		w.buf = binary.LittleEndian.AppendUint16(w.buf, t.Profile)
		w.buf = binary.LittleEndian.AppendUint32(w.buf, t.Number)
	}
}

func (w *Writer) parent() Kind {
	if len(w.stack) == 0 {
		return KindInvalid
	}
	return w.stack[len(w.stack)-1].kind
}

// checkTag applies spec A.5 and A.2.2: array members are anonymous, structure
// members are not, and context tags only appear inside a structure or list.
func checkTag(parent Kind, t Tag) error {
	switch {
	case parent == KindArray && t.Kind != TagAnonymous:
		return ErrBadTag
	case parent == KindStruct && t.Kind == TagAnonymous:
		return ErrBadTag
	case t.Kind == TagContext && parent != KindStruct && parent != KindList:
		return ErrBadTag
	case t.Kind == TagContext && t.Number > math.MaxUint8:
		return ErrBadTag
	}
	return nil
}

// Len returns the number of bytes written so far.
func (w *Writer) Len() int { return len(w.buf) }

// Copy writes the element r is positioned on with tag t, re-encoded with the
// smallest widths; a container is copied whole and r is left after it.
func (w *Writer) Copy(t Tag, r *Reader) error {
	if w.err != nil {
		return w.err
	}
	switch r.Kind() {
	case KindInt:
		v, _ := r.Int()
		w.Int(t, v)
	case KindUint:
		v, _ := r.Uint()
		w.Uint(t, v)
	case KindBool:
		v, _ := r.Bool()
		w.Bool(t, v)
	case KindFloat:
		v, _ := r.Float()
		if r.IsFloat32() {
			w.Float32(t, float32(v))
		} else {
			w.Float64(t, v)
		}
	case KindString:
		v, err := r.String()
		if err != nil {
			return err
		}
		w.String(t, v)
	case KindBytes:
		v, _ := r.OctetString()
		w.OctetString(t, v)
	case KindNull:
		w.Null(t)
	case KindStruct, KindArray, KindList:
		w.open(t, [...]byte{typeStruct, typeArray, typeList}[r.Kind()-KindStruct], r.Kind())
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
			if err := w.Copy(r.Tag(), r); err != nil {
				return err
			}
		}
		if err := r.Exit(); err != nil {
			return err
		}
		w.End()
	default:
		return ErrType
	}
	return w.err
}

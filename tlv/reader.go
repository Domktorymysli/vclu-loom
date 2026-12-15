package tlv

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"unicode/utf8"
)

// Reader walks a TLV payload element by element. It never panics on bad
// input and limits nesting to MaxDepth.
//
//	r := tlv.NewReader(b)
//	for r.Next() == nil { ... r.Tag(), r.Kind(), r.Uint() ... }
//
// The first error is sticky: every later call returns it.
type Reader struct {
	buf   []byte
	off   int
	stack []level
	err   error

	// current element
	tag     Tag
	kind    Kind
	num     uint64 // int, uint, bool, float bits
	float32 bool
	data    []byte // string, octet string
	open    bool   // current element is a container not yet entered or skipped
	atEnd   bool   // positioned on an end-of-container marker
}

func NewReader(b []byte) *Reader { return &Reader{buf: b} }

// Next moves to the next element of the current container. It returns io.EOF
// at the end of the container (or of the payload at top level).
func (r *Reader) Next() error {
	if r.err != nil {
		return r.err
	}
	if r.atEnd {
		return io.EOF
	}
	if r.open {
		if err := r.skipContainer(); err != nil {
			return err
		}
	}
	err := r.next()
	if err != nil && !errors.Is(err, io.EOF) {
		r.fail(err)
	}
	return err
}

func (r *Reader) fail(err error) {
	r.err = err
	r.kind, r.data, r.num, r.open = KindInvalid, nil, 0, false
}

func (r *Reader) next() error {
	r.kind, r.data, r.num, r.float32 = KindInvalid, nil, 0, false
	if r.off >= len(r.buf) {
		if len(r.stack) > 0 {
			return ErrTruncated
		}
		return io.EOF
	}
	ctrl := r.buf[r.off]
	if ctrl&typeMask == typeEndOfCont {
		if ctrl != typeEndOfCont || len(r.stack) == 0 {
			return ErrInvalid
		}
		r.atEnd = true
		r.kind = KindEnd
		return io.EOF
	}
	r.off++
	tag, err := r.readTag(ctrl & tagControlMask)
	if err != nil {
		return err
	}
	if err := checkTag(r.parent(), tag); err != nil {
		return err
	}
	if len(r.stack) > 0 && !r.stack[len(r.stack)-1].add(tag) {
		return ErrBadTag
	}
	r.tag = tag
	return r.readValue(ctrl & typeMask)
}

func (r *Reader) Tag() Tag   { return r.tag }
func (r *Reader) Kind() Kind { return r.kind }

// IsFloat32 reports whether the current float was encoded in 4 bytes.
func (r *Reader) IsFloat32() bool { return r.float32 }

func (r *Reader) Int() (int64, error) {
	if r.kind != KindInt {
		return 0, ErrType
	}
	return int64(r.num), nil
}

func (r *Reader) Uint() (uint64, error) {
	if r.kind != KindUint {
		return 0, ErrType
	}
	return r.num, nil
}

func (r *Reader) Bool() (bool, error) {
	if r.kind != KindBool {
		return false, ErrType
	}
	return r.num == 1, nil
}

func (r *Reader) Float() (float64, error) {
	if r.kind != KindFloat {
		return 0, ErrType
	}
	if r.float32 {
		return float64(math.Float32frombits(uint32(r.num))), nil
	}
	return math.Float64frombits(r.num), nil
}

// String returns a UTF-8 string; invalid UTF-8 is an error.
func (r *Reader) String() (string, error) {
	if r.kind != KindString {
		return "", ErrType
	}
	if !utf8.Valid(r.data) {
		return "", ErrInvalid
	}
	return string(r.data), nil
}

// OctetString returns the bytes; the slice aliases the input buffer.
func (r *Reader) OctetString() ([]byte, error) {
	if r.kind != KindBytes {
		return nil, ErrType
	}
	return r.data, nil
}

// Enter steps into the current container; Next then walks its members.
func (r *Reader) Enter() error {
	if r.err != nil {
		return r.err
	}
	if !r.open {
		return ErrType
	}
	if len(r.stack) >= MaxDepth {
		r.fail(ErrTooDeep)
		return ErrTooDeep
	}
	r.stack = append(r.stack, level{kind: r.kind})
	r.open = false
	return nil
}

// Exit skips what is left of the current container and steps out of it.
func (r *Reader) Exit() error {
	if r.err != nil {
		return r.err
	}
	if len(r.stack) == 0 {
		return ErrUnbalanced
	}
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	r.off++ // end-of-container marker
	r.atEnd = false
	r.stack = r.stack[:len(r.stack)-1]
	r.kind = KindInvalid
	return nil
}

func (r *Reader) parent() Kind {
	if len(r.stack) == 0 {
		return KindInvalid
	}
	return r.stack[len(r.stack)-1].kind
}

func (r *Reader) skipContainer() error {
	if err := r.Enter(); err != nil {
		return err
	}
	return r.Exit()
}

func (r *Reader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.buf)-r.off) {
		return nil, ErrTruncated
	}
	b := r.buf[r.off : r.off+int(n)]
	r.off += int(n)
	return b, nil
}

// fixed reads a little-endian unsigned number of width 1, 2, 4 or 8 bytes.
func (r *Reader) fixed(width int) (uint64, error) {
	b, err := r.take(uint64(width))
	if err != nil {
		return 0, err
	}
	switch width {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case 4:
		return uint64(binary.LittleEndian.Uint32(b)), nil
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *Reader) readTag(tc byte) (Tag, error) {
	switch tc {
	case tcAnonymous:
		return Anonymous(), nil
	case tcContext:
		n, err := r.fixed(1)
		return Tag{Kind: TagContext, Number: uint32(n)}, err
	case tcCommon2, tcCommon4, tcImplicit2, tcImplicit4:
		width := 2
		if tc == tcCommon4 || tc == tcImplicit4 {
			width = 4
		}
		n, err := r.fixed(width)
		kind := TagCommonProfile
		if tc == tcImplicit2 || tc == tcImplicit4 {
			kind = TagImplicitProfile
		}
		return Tag{Kind: kind, Number: uint32(n)}, err
	}
	vendor, err := r.fixed(2)
	if err != nil {
		return Tag{}, err
	}
	profile, err := r.fixed(2)
	if err != nil {
		return Tag{}, err
	}
	width := 2
	if tc == tcFullyQual8 {
		width = 4
	}
	n, err := r.fixed(width)
	return FullyQualified(uint16(vendor), uint16(profile), uint32(n)).canonical(), err
}

func (r *Reader) readValue(code byte) error {
	var err error
	switch {
	case code <= 0x03:
		width := 1 << code
		r.kind = KindInt
		r.num, err = r.fixed(width)
		r.num = signExtend(r.num, width)
	case code <= 0x07:
		r.kind = KindUint
		r.num, err = r.fixed(1 << (code - typeUint8))
	case code == typeFalse || code == typeTrue:
		r.kind = KindBool
		r.num = uint64(code - typeFalse)
	case code == typeFloat32:
		r.kind, r.float32 = KindFloat, true
		r.num, err = r.fixed(4)
	case code == typeFloat64:
		r.kind = KindFloat
		r.num, err = r.fixed(8)
	case code <= 0x0F:
		r.kind = KindString
		r.data, err = r.lengthPrefixed(code - typeUTF8Len1)
	case code <= 0x13:
		r.kind = KindBytes
		r.data, err = r.lengthPrefixed(code - typeBytesLen1)
	case code == typeNull:
		r.kind = KindNull
	case code == typeStruct, code == typeArray, code == typeList:
		r.kind = [...]Kind{KindStruct, KindArray, KindList}[code-typeStruct]
		r.open = true
	default:
		return ErrInvalid
	}
	return err
}

func (r *Reader) lengthPrefixed(widthCode byte) ([]byte, error) {
	n, err := r.fixed(1 << widthCode)
	if err != nil {
		return nil, err
	}
	return r.take(n)
}

func signExtend(v uint64, width int) uint64 {
	shift := 64 - 8*width
	return uint64(int64(v<<shift) >> shift)
}

package cert

import "bytes"

// Strict DER (X.690 10) for the subset Matter certificates use: one-byte tags, definite
// minimal lengths of at most two length bytes.

const (
	tagBoolean     = 0x01
	tagInteger     = 0x02
	tagBitString   = 0x03
	tagOctetString = 0x04
	tagNull        = 0x05
	tagOID         = 0x06
	tagUTF8String  = 0x0c
	tagPrintable   = 0x13
	tagIA5String   = 0x16
	tagUTCTime     = 0x17
	tagGeneralized = 0x18
	tagSequence    = 0x30
	tagSet         = 0x31
	tagContext0    = 0xa0 // [0] constructed
	tagContext3    = 0xa3 // [3] constructed
	tagImplicit0   = 0x80 // [0] primitive
)

type derReader struct{ b []byte }

func (r *derReader) empty() bool { return len(r.b) == 0 }

// peek returns the next tag without consuming it.
func (r *derReader) peek() (byte, bool) {
	if len(r.b) == 0 {
		return 0, false
	}
	return r.b[0], true
}

// next reads one element and returns its tag, content and full encoding.
func (r *derReader) next() (tag byte, content, full []byte, ok bool) {
	b := r.b
	if len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, false
	}
	tag = b[0]
	n, hl := 0, 2
	switch l := b[1]; {
	case l < 0x80:
		n = int(l)
	case l == 0x81 && len(b) >= 3 && b[2] >= 0x80:
		n, hl = int(b[2]), 3
	case l == 0x82 && len(b) >= 4 && b[2] != 0:
		n, hl = int(b[2])<<8|int(b[3]), 4
	default:
		return 0, nil, nil, false
	}
	if n > len(b)-hl {
		return 0, nil, nil, false
	}
	full = b[:hl+n]
	r.b = b[hl+n:]
	return tag, full[hl:], full, true
}

// read reads one element with the given tag.
func (r *derReader) read(tag byte) ([]byte, bool) {
	t, c, _, ok := r.next()
	if !ok || t != tag {
		return nil, false
	}
	return c, true
}

// readFull is read that also returns the whole encoding.
func (r *derReader) readFull(tag byte) (content, full []byte, ok bool) {
	t, c, f, ok := r.next()
	if !ok || t != tag {
		return nil, nil, false
	}
	return c, f, true
}

// sub reads a constructed element and returns a reader over its content.
func (r *derReader) sub(tag byte) (*derReader, bool) {
	c, ok := r.read(tag)
	if !ok {
		return nil, false
	}
	return &derReader{c}, true
}

// readOID reads an OBJECT IDENTIFIER and returns its content bytes.
func (r *derReader) readOID() ([]byte, bool) {
	c, ok := r.read(tagOID)
	if !ok || len(c) == 0 || c[len(c)-1]&0x80 != 0 {
		return nil, false
	}
	for i := range c {
		// a subidentifier starts with 0x80 only when it is not minimal
		if c[i] == 0x80 && (i == 0 || c[i-1]&0x80 == 0) {
			return nil, false
		}
	}
	return c, true
}

// readBool reads a DER BOOLEAN (0xff or 0x00).
func (r *derReader) readBool() (bool, bool) {
	c, ok := r.read(tagBoolean)
	if !ok || len(c) != 1 || (c[0] != 0 && c[0] != 0xff) {
		return false, false
	}
	return c[0] == 0xff, true
}

// readInteger reads a minimal INTEGER and returns its content bytes.
func (r *derReader) readInteger() ([]byte, bool) {
	c, ok := r.read(tagInteger)
	if !ok || !minimalInteger(c) {
		return nil, false
	}
	return c, true
}

// readSmallUint reads a non-negative INTEGER no larger than max.
func (r *derReader) readSmallUint(maxValue int) (int, bool) {
	c, ok := r.readInteger()
	if !ok || c[0]&0x80 != 0 || len(c) > 3 {
		return 0, false
	}
	v := 0
	for _, b := range c {
		v = v<<8 | int(b)
	}
	return v, v <= maxValue
}

func minimalInteger(c []byte) bool {
	if len(c) == 0 {
		return false
	}
	if len(c) > 1 && ((c[0] == 0 && c[1]&0x80 == 0) || (c[0] == 0xff && c[1]&0x80 != 0)) {
		return false
	}
	return true
}

// readBitString reads a BIT STRING whose unused bits are zero; it returns the unused bit count and data.
func (r *derReader) readBitString() (unused int, data []byte, ok bool) {
	c, ok := r.read(tagBitString)
	if !ok || len(c) == 0 || c[0] > 7 || (len(c) == 1 && c[0] != 0) {
		return 0, nil, false
	}
	unused, data = int(c[0]), c[1:]
	if len(data) > 0 && data[len(data)-1]&(1<<unused-1) != 0 {
		return 0, nil, false
	}
	return unused, data, true
}

// derWriter builds DER bottom up.
func derElem(tag byte, content ...[]byte) []byte {
	n := 0
	for _, c := range content {
		n += len(c)
	}
	out := make([]byte, 0, n+4)
	out = append(out, tag)
	out = appendDERLength(out, n)
	for _, c := range content {
		out = append(out, c...)
	}
	return out
}

func appendDERLength(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n))
	case n <= 0xff:
		return append(dst, 0x81, byte(n))
	default:
		return append(dst, 0x82, byte(n>>8), byte(n))
	}
}

// derUint encodes a non-negative integer given as big-endian bytes as a minimal INTEGER.
func derUint(v []byte) []byte {
	v = bytes.TrimLeft(v, "\x00")
	if len(v) == 0 || v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	return derElem(tagInteger, v)
}

func derBool(v bool) []byte {
	if v {
		return []byte{tagBoolean, 1, 0xff}
	}
	return []byte{tagBoolean, 1, 0}
}

// Object identifiers, content bytes only.
var (
	oidECDSAWithSHA256 = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}

	oidBasicConstraints = []byte{0x55, 0x1d, 0x13}
	oidKeyUsage         = []byte{0x55, 0x1d, 0x0f}
	oidExtKeyUsage      = []byte{0x55, 0x1d, 0x25}
	oidSubjectKeyID     = []byte{0x55, 0x1d, 0x0e}
	oidAuthorityKeyID   = []byte{0x55, 0x1d, 0x23}

	oidDomainComponent = []byte{0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19}

	// 1.3.6.1.4.1.37244, the CSA arc (spec 6.1.1); 1.x operational, 2.x attestation.
	oidMatterArc = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xa2, 0x7c}

	// 1.3.6.1.5.5.7.3.x key purposes
	oidKeyPurposeArc = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03}
)

// algECDSAWithSHA256 is the AlgorithmIdentifier without parameters (RFC 5758 3.2).
var algECDSAWithSHA256 = derElem(tagSequence, derElem(tagOID, oidECDSAWithSHA256))

// spkiPrefix precedes the 65-byte point in a P-256 SubjectPublicKeyInfo.
var spkiPrefix = []byte{
	0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
}

func matterOID(arc, n byte) []byte {
	return append(append([]byte{}, oidMatterArc...), arc, n)
}

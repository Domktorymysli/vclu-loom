package mdns

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
)

// Name is a domain name as its labels, without the root label.
type Name []string

// Name limits (RFC 1035 2.3.4).
const (
	maxLabelLen = 63
	maxNameLen  = 255 // wire length, root byte included
)

var (
	errTruncated  = errors.New("mdns: truncated message")
	errPointer    = errors.New("mdns: bad compression pointer")
	errLabelType  = errors.New("mdns: unsupported label type")
	errNameLength = errors.New("mdns: name too long")
	errLabel      = errors.New("mdns: empty or too long label")
)

// ParseName splits a dotted name; a trailing dot is ignored. Labels cannot hold dots.
func ParseName(s string) Name {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return Name{}
	}
	return Name(strings.Split(s, "."))
}

// String joins the labels with dots.
func (n Name) String() string { return strings.Join(n, ".") }

// Equal compares names ignoring ASCII case (RFC 6762 16).
func (n Name) Equal(m Name) bool { return slices.EqualFunc(n, m, strings.EqualFold) }

// HasSuffix reports whether n ends with the labels of m, ignoring case.
func (n Name) HasSuffix(m Name) bool {
	if len(m) > len(n) {
		return false
	}
	return n[len(n)-len(m):].Equal(m)
}

// Append returns n followed by the labels of m, in a new slice.
func (n Name) Append(m ...string) Name {
	out := make(Name, 0, len(n)+len(m))
	return append(append(out, n...), m...)
}

// key is a case-folded form for maps.
func (n Name) key() string {
	var b strings.Builder
	for _, l := range n {
		b.WriteByte(byte(len(l)))
		b.WriteString(strings.ToLower(l))
	}
	return b.String()
}

func (n Name) check() error {
	total := 1
	for _, l := range n {
		if len(l) == 0 || len(l) > maxLabelLen {
			return errLabel
		}
		total += 1 + len(l)
	}
	if total > maxNameLen {
		return errNameLength
	}
	return nil
}

// readName decodes the name at off and returns it with the offset after it.
// Each pointer must point before the start of the run of labels it ends, so a
// chain of pointers always moves backwards and cannot loop.
func readName(msg []byte, off int) (Name, int, error) {
	var n Name
	end := -1
	segStart := off
	total := 1
	for {
		if off >= len(msg) {
			return nil, 0, errTruncated
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return n, end, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return nil, 0, errTruncated
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if ptr >= segStart {
				return nil, 0, errPointer
			}
			if end < 0 {
				end = off + 2
			}
			segStart, off = ptr, ptr
		case l&0xC0 != 0:
			return nil, 0, errLabelType
		default:
			if off+1+l > len(msg) {
				return nil, 0, errTruncated
			}
			total += 1 + l
			if total > maxNameLen {
				return nil, 0, errNameLength
			}
			n = append(n, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

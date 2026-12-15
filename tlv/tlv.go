// Package tlv implements Matter TLV, the binary encoding used for all
// Matter payloads (spec Appendix A).
package tlv

import (
	"errors"
	"fmt"
)

// Kind is the type of a TLV element, without its width.
type Kind uint8

const (
	KindInvalid Kind = iota
	KindInt
	KindUint
	KindBool
	KindFloat
	KindString // UTF-8
	KindBytes  // octet string
	KindNull
	KindStruct
	KindArray
	KindList
	KindEnd // end of container
)

func (k Kind) String() string {
	switch k {
	case KindInt:
		return "int"
	case KindUint:
		return "uint"
	case KindBool:
		return "bool"
	case KindFloat:
		return "float"
	case KindString:
		return "string"
	case KindBytes:
		return "bytes"
	case KindNull:
		return "null"
	case KindStruct:
		return "struct"
	case KindArray:
		return "array"
	case KindList:
		return "list"
	case KindEnd:
		return "end"
	}
	return "invalid"
}

// Element type codes (low 5 bits of the control byte).
const (
	typeInt8       = 0x00 // 0x00-0x03: 1, 2, 4, 8 bytes
	typeUint8      = 0x04 // 0x04-0x07
	typeFalse      = 0x08
	typeTrue       = 0x09
	typeFloat32    = 0x0A
	typeFloat64    = 0x0B
	typeUTF8Len1   = 0x0C // 0x0C-0x0F: length in 1, 2, 4, 8 bytes
	typeBytesLen1  = 0x10 // 0x10-0x13
	typeNull       = 0x14
	typeStruct     = 0x15
	typeArray      = 0x16
	typeList       = 0x17
	typeEndOfCont  = 0x18
	typeMask       = 0x1F
	tagControlMask = 0xE0
)

// TagKind is the form of a tag (spec A.8).
type TagKind uint8

const (
	TagAnonymous TagKind = iota
	TagContext
	TagCommonProfile
	TagImplicitProfile
	TagFullyQualified
)

// Tag identifies an element inside its container.
type Tag struct {
	Kind    TagKind
	Vendor  uint16 // fully qualified only
	Profile uint16 // fully qualified only
	Number  uint32 // context tags fit in 8 bits
}

func Anonymous() Tag               { return Tag{} }
func Context(n uint8) Tag          { return Tag{Kind: TagContext, Number: uint32(n)} }
func CommonProfile(n uint32) Tag   { return Tag{Kind: TagCommonProfile, Number: n} }
func ImplicitProfile(n uint32) Tag { return Tag{Kind: TagImplicitProfile, Number: n} }
func FullyQualified(vendor, profile uint16, n uint32) Tag {
	return Tag{Kind: TagFullyQualified, Vendor: vendor, Profile: profile, Number: n}
}

func (t Tag) String() string {
	switch t.Kind {
	case TagAnonymous:
		return "anon"
	case TagContext:
		return fmt.Sprintf("%d", t.Number)
	case TagCommonProfile:
		return fmt.Sprintf("common:%d", t.Number)
	case TagImplicitProfile:
		return fmt.Sprintf("implicit:%d", t.Number)
	}
	return fmt.Sprintf("0x%04X:0x%04X:%d", t.Vendor, t.Profile, t.Number)
}

// canonical returns the common profile form of a fully qualified tag with
// vendor 0 and profile 0; connectedhomeip treats them as one tag (kCommonProfileId 0).
func (t Tag) canonical() Tag {
	if t.Kind == TagFullyQualified && t.Vendor == 0 && t.Profile == 0 {
		return CommonProfile(t.Number)
	}
	return t
}

// level is an open container; structures remember member tags to reject repeats (spec A.5.1).
type level struct {
	kind Kind
	seen map[Tag]struct{}
}

// add records a member tag and reports false if a structure already has it.
func (l *level) add(t Tag) bool {
	if l.kind != KindStruct {
		return true
	}
	if _, dup := l.seen[t]; dup {
		return false
	}
	if l.seen == nil {
		l.seen = map[Tag]struct{}{}
	}
	l.seen[t] = struct{}{}
	return true
}

// Tag control codes (high 3 bits of the control byte).
const (
	tcAnonymous  = 0 << 5
	tcContext    = 1 << 5
	tcCommon2    = 2 << 5
	tcCommon4    = 3 << 5
	tcImplicit2  = 4 << 5
	tcImplicit4  = 5 << 5
	tcFullyQual6 = 6 << 5
	tcFullyQual8 = 7 << 5
)

var (
	ErrTruncated  = errors.New("tlv: truncated")
	ErrInvalid    = errors.New("tlv: invalid encoding")
	ErrType       = errors.New("tlv: wrong element type")
	ErrTooDeep    = errors.New("tlv: nesting too deep")
	ErrBadTag     = errors.New("tlv: tag not allowed here")
	ErrUnbalanced = errors.New("tlv: unbalanced container")
	ErrTooLarge   = errors.New("tlv: too many elements")
)

// MaxDepth limits container nesting when reading untrusted input.
const MaxDepth = 32

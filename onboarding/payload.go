// Package onboarding implements the Matter Onboarding Payload (spec 5.1):
// the QR code ("MT:" Base-38), the Manual Pairing Code with its Verhoeff
// check digit, the optional TLV data and the NFC NDEF record.
//
// Parsers check only the encoding, like connectedhomeip's parsers; Validate*
// and Parse check the values as well.
package onboarding

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

var (
	ErrSyntax     = errors.New("onboarding: invalid character or prefix")
	ErrLength     = errors.New("onboarding: invalid length")
	ErrCheckDigit = errors.New("onboarding: check digit mismatch")
	ErrInvalid    = errors.New("onboarding: invalid payload")
	ErrNotFound   = errors.New("onboarding: element not found")
)

// Flow is the Device Commissioning Flow (spec 5.1.1.3, Table 59).
type Flow uint8

const (
	FlowStandard   Flow = 0
	FlowUserIntent Flow = 1
	FlowCustom     Flow = 2 // 3 is reserved
)

// Capabilities is the Discovery Capabilities Bitmask (spec Table 60).
type Capabilities uint8

const (
	// CapSoftAP is reserved in spec 1.6.1 (bit 0); connectedhomeip still produces and accepts it.
	CapSoftAP    Capabilities = 1 << 0
	CapBLE       Capabilities = 1 << 1
	CapOnNetwork Capabilities = 1 << 2
	CapWiFiPAF   Capabilities = 1 << 3
	CapNFC       Capabilities = 1 << 4
	CapThread    Capabilities = 1 << 5 // provisional in 1.6.1

	capKnown = CapSoftAP | CapBLE | CapOnNetwork | CapWiFiPAF | CapNFC | CapThread
)

// Discriminator is the 12-bit discriminator, or only its upper 4 bits when
// it comes from a Manual Pairing Code (spec 5.1.1.5).
type Discriminator struct {
	Value uint16 // 0..0xFFF, or 0..0xF when Short
	Short bool
}

func LongDiscriminator(v uint16) Discriminator { return Discriminator{Value: v} }
func ShortDiscriminator(v uint8) Discriminator { return Discriminator{Value: uint16(v), Short: true} }

// ShortValue is the upper 4 bits, as the Manual Pairing Code carries them.
func (d Discriminator) ShortValue() uint8 {
	if d.Short {
		return uint8(d.Value)
	}
	return uint8(d.Value >> 8)
}

func (d Discriminator) valid() bool {
	if d.Short {
		return d.Value <= 0xF
	}
	return d.Value <= 0xFFF
}

// Payload is the content of an Onboarding Payload (spec 5.1.1).
type Payload struct {
	Version   uint8
	VendorID  uint16
	ProductID uint16
	Flow      Flow
	// Capabilities is required in a QR code; a Manual Pairing Code has none.
	Capabilities    Capabilities
	HasCapabilities bool
	Discriminator   Discriminator
	Passcode        uint32
	// Elements is the optional TLV data (spec 5.1.5): context tags 0x00-0x7F
	// Matter-common, 0x80-0xFF manufacturer-specific. QR code only.
	Elements []tlv.Value
}

// Mode selects how strictly values are checked, after connectedhomeip's ValidationMode.
type Mode uint8

const (
	Produce Mode = iota // only what the spec allows today
	Consume             // also flags and elements reserved for future use
)

// Passcode limits (spec 5.1.1.6).
const (
	MinPasscode = mcrypto.MinPasscode
	MaxPasscode = mcrypto.MaxPasscode
)

// Common element tags (spec Table 65).
const (
	TagSerialNumber         uint8 = 0x00
	TagPBKDFIterations      uint8 = 0x01
	TagPBKDFSalt            uint8 = 0x02
	TagNumberOfDevices      uint8 = 0x03
	TagCommissioningTimeout uint8 = 0x04
)

// ValidPasscode reports whether p is in range and not one of the invalid passcodes
// (spec 5.1.1.6, 5.1.7.1); the rule lives in mcrypto, which refuses such passcodes for PASE.
func ValidPasscode(p uint32) bool { return mcrypto.ValidPasscode(p) }

// RandomPasscode draws 27 random bits from r until they form a valid passcode (spec 5.1.7).
func RandomPasscode(r io.Reader) (uint32, error) {
	var b [4]byte
	for range 1000 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		p := (uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24) & (1<<passcodeBits - 1)
		if ValidPasscode(p) {
			return p, nil
		}
	}
	return 0, errors.New("onboarding: random source gives no valid passcode")
}

// ValidateQRCode checks the values a QR code carries (connectedhomeip isValidQRCodePayload).
func (p *Payload) ValidateQRCode(m Mode) error {
	if p.Version >= 1<<versionBits {
		return fmt.Errorf("%w: version %d", ErrInvalid, p.Version)
	}
	if p.Flow > FlowCustom {
		return fmt.Errorf("%w: commissioning flow %d", ErrInvalid, p.Flow)
	}
	if p.Discriminator.Short {
		return fmt.Errorf("%w: a QR code needs the long discriminator", ErrInvalid)
	}
	if !p.HasCapabilities {
		return fmt.Errorf("%w: a QR code needs the discovery capabilities", ErrInvalid)
	}
	if m == Produce && p.Capabilities&^capKnown != 0 {
		return fmt.Errorf("%w: reserved discovery capability bits 0x%02X", ErrInvalid, uint8(p.Capabilities&^capKnown))
	}
	if err := p.validateCommon(); err != nil {
		return err
	}
	return p.validateElements(m)
}

// ValidateManualCode checks the values a Manual Pairing Code carries.
func (p *Payload) ValidateManualCode() error { return p.validateCommon() }

func (p *Payload) validateCommon() error {
	if p.Version != 0 {
		return fmt.Errorf("%w: version %d", ErrInvalid, p.Version)
	}
	if !p.Discriminator.valid() {
		return fmt.Errorf("%w: discriminator %d", ErrInvalid, p.Discriminator.Value)
	}
	if !ValidPasscode(p.Passcode) {
		return fmt.Errorf("%w: passcode %d", ErrInvalid, p.Passcode)
	}
	// spec 2.5.2 Table 1: 0 or a manufacturer code or a test vendor.
	if p.VendorID > 0xFFF4 {
		return fmt.Errorf("%w: vendor ID 0x%04X", ErrInvalid, p.VendorID)
	}
	// spec 2.5.3: product ID 0 only for anonymized payloads, which carry no vendor either.
	if p.ProductID == 0 && p.VendorID != 0 {
		return fmt.Errorf("%w: product ID 0 with vendor ID 0x%04X", ErrInvalid, p.VendorID)
	}
	return nil
}

// validateElements checks the TLV data against spec 5.1.5 and Table 65.
func (p *Payload) validateElements(m Mode) error {
	var salt, iter bool
	for _, e := range p.Elements {
		n, err := elementTag(e)
		if err != nil {
			return err
		}
		bad := false
		switch n {
		case TagSerialNumber:
			str := e.Kind == tlv.KindString && len(e.Str) >= 1 && len(e.Str) <= 32
			bad = !str && e.Kind != tlv.KindUint
		case TagPBKDFIterations:
			iter = true
			bad = e.Kind != tlv.KindUint || e.Uint < 1000 || e.Uint > 100000 // spec 3.9
		case TagPBKDFSalt:
			salt = true
			bad = e.Kind != tlv.KindBytes || len(e.Bytes) < 16 || len(e.Bytes) > 32
		case TagNumberOfDevices:
			bad = e.Kind != tlv.KindUint || e.Uint < 1 || e.Uint > 255
		case TagCommissioningTimeout:
			bad = e.Kind != tlv.KindUint
		default:
			bad = n < 0x80 && m == Produce // reserved common tags
		}
		if bad {
			return fmt.Errorf("%w: TLV element %d (%s)", ErrInvalid, n, e.Kind)
		}
	}
	if salt != iter {
		return fmt.Errorf("%w: PBKDF salt and iterations go together", ErrInvalid)
	}
	return nil
}

func elementTag(e tlv.Value) (uint8, error) {
	if e.Tag.Kind != tlv.TagContext || e.Tag.Number > 0xFF {
		return 0, fmt.Errorf("%w: TLV element tag %s is not a context tag", ErrInvalid, e.Tag)
	}
	return uint8(e.Tag.Number), nil
}

// Element returns the TLV element with the given tag.
func (p *Payload) Element(tag uint8) (tlv.Value, bool) {
	for _, e := range p.Elements {
		if e.Tag == tlv.Context(tag) {
			return e, true
		}
	}
	return tlv.Value{}, false
}

// SetElement adds e, or replaces the element with the same tag; e.Tag must be a context tag.
func (p *Payload) SetElement(e tlv.Value) error {
	if _, err := elementTag(e); err != nil {
		return err
	}
	for i := range p.Elements {
		if p.Elements[i].Tag == e.Tag {
			p.Elements[i] = e
			return nil
		}
	}
	p.Elements = append(p.Elements, e)
	return nil
}

// RemoveElement removes the element with the given tag; ErrNotFound if there is none.
func (p *Payload) RemoveElement(tag uint8) error {
	for i, e := range p.Elements {
		if e.Tag == tlv.Context(tag) {
			p.Elements = slices.Delete(p.Elements, i, i+1)
			return nil
		}
	}
	return ErrNotFound
}

// SetVendorString sets a manufacturer-specific string element (tags 0x80-0xFF, spec 5.1.5.1).
func (p *Payload) SetVendorString(tag uint8, s string) error {
	if tag < 0x80 {
		return fmt.Errorf("%w: vendor tag 0x%02X is a Matter-common tag", ErrInvalid, tag)
	}
	return p.SetElement(tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindString, Str: s})
}

// SetVendorInt sets a manufacturer-specific signed integer element.
func (p *Payload) SetVendorInt(tag uint8, v int64) error {
	if tag < 0x80 {
		return fmt.Errorf("%w: vendor tag 0x%02X is a Matter-common tag", ErrInvalid, tag)
	}
	return p.SetElement(tlv.Value{Tag: tlv.Context(tag), Kind: tlv.KindInt, Int: v})
}

// VendorElements returns the manufacturer-specific elements.
func (p *Payload) VendorElements() []tlv.Value {
	var out []tlv.Value
	for _, e := range p.Elements {
		if e.Tag.Kind == tlv.TagContext && e.Tag.Number >= 0x80 {
			out = append(out, e)
		}
	}
	return out
}

func (p *Payload) SetSerialNumber(s string) {
	_ = p.SetElement(tlv.Value{Tag: tlv.Context(TagSerialNumber), Kind: tlv.KindString, Str: s})
}

func (p *Payload) SetSerialNumberUint(n uint64) {
	_ = p.SetElement(tlv.Value{Tag: tlv.Context(TagSerialNumber), Kind: tlv.KindUint, Uint: n})
}

// SerialNumber returns the serial number element as text; a numeric one in decimal.
func (p *Payload) SerialNumber() (string, bool) {
	e, ok := p.Element(TagSerialNumber)
	switch {
	case !ok:
		return "", false
	case e.Kind == tlv.KindString:
		return e.Str, true
	case e.Kind == tlv.KindUint:
		return strconv.FormatUint(e.Uint, 10), true
	}
	return "", false
}

func (p *Payload) RemoveSerialNumber() error { return p.RemoveElement(TagSerialNumber) }

// Equal compares two payloads; the order of TLV elements does not matter.
func (p *Payload) Equal(q *Payload) bool {
	if p.Version != q.Version || p.VendorID != q.VendorID || p.ProductID != q.ProductID ||
		p.Flow != q.Flow || p.HasCapabilities != q.HasCapabilities ||
		(p.HasCapabilities && p.Capabilities != q.Capabilities) ||
		p.Discriminator != q.Discriminator || p.Passcode != q.Passcode ||
		len(p.Elements) != len(q.Elements) {
		return false
	}
	for _, e := range p.Elements {
		f, ok := q.Element(uint8(e.Tag.Number))
		if !ok || !sameValue(e, f) {
			return false
		}
	}
	return true
}

func sameValue(a, b tlv.Value) bool {
	if a.Tag != b.Tag || a.Kind != b.Kind || a.Int != b.Int || a.Uint != b.Uint || a.Bool != b.Bool ||
		math.Float64bits(a.Float) != math.Float64bits(b.Float) || a.Float32 != b.Float32 || a.Str != b.Str || !bytes.Equal(a.Bytes, b.Bytes) ||
		len(a.Children) != len(b.Children) {
		return false
	}
	for i := range a.Children {
		if !sameValue(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}

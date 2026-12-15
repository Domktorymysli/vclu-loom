package onboarding

import (
	"fmt"
	"strconv"
	"strings"
)

// Manual Pairing Code lengths with the check digit (spec 5.1.4.1, Tables 63 and 64).
const (
	ManualCodeShortLength = 11
	ManualCodeLongLength  = 21
)

// ManualCode returns the Manual Pairing Code after ValidateManualCode. A
// payload with a non-standard flow gets the 21-digit form with Vendor and
// Product ID (spec 5.1.4.1, Custom Flow for Manual Pairing Code).
func (p *Payload) ManualCode() (string, error) {
	if err := p.ValidateManualCode(); err != nil {
		return "", err
	}
	return p.ManualCodeUnchecked()
}

// ManualCodeUnchecked encodes without checking values, only that they fit their digits.
func (p *Payload) ManualCodeUnchecked() (string, error) {
	d := p.Discriminator
	if !d.valid() || p.Passcode >= 1<<passcodeBits {
		return "", fmt.Errorf("%w: a value does not fit its field", ErrInvalid)
	}
	short := uint32(d.ShortValue())
	vidPID := uint32(0)
	if p.Flow != FlowStandard {
		vidPID = 1
	}
	digits := fmt.Sprintf("%01d%05d%04d", vidPID<<2|short>>2, (short&3)<<14|p.Passcode&0x3FFF, p.Passcode>>14)
	if vidPID == 1 {
		digits += fmt.Sprintf("%05d%05d", p.VendorID, p.ProductID)
	}
	c, _ := verhoeffCheckDigit(digits)
	return digits + string(c), nil
}

// NormalizeManualCode drops the dashes and spaces a user or another app may
// add for readability (spec 5.1.4.2).
func NormalizeManualCode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, s)
}

// ParseManualCode decodes an 11- or 21-digit Manual Pairing Code. It checks
// the encoding and the check digit, not the values (passcode 0 excepted, like connectedhomeip).
func ParseManualCode(s string) (Payload, error) {
	s = NormalizeManualCode(s)
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return Payload{}, fmt.Errorf("%w: %q in a Manual Pairing Code", ErrSyntax, s[i])
		}
	}
	if len(s) != ManualCodeShortLength && len(s) != ManualCodeLongLength {
		return Payload{}, fmt.Errorf("%w: Manual Pairing Code of %d digits", ErrLength, len(s))
	}
	if !verhoeffValid(s) {
		return Payload{}, ErrCheckDigit
	}
	digit1 := num(s[0:1])
	if digit1 > 7 {
		return Payload{}, fmt.Errorf("%w: first digit %d is not version 0", ErrInvalid, digit1)
	}
	long := digit1&4 != 0
	if long != (len(s) == ManualCodeLongLength) {
		return Payload{}, fmt.Errorf("%w: VID_PID_PRESENT does not match %d digits", ErrLength, len(s))
	}
	chunk2, chunk3 := num(s[1:6]), num(s[6:10])
	if chunk2 > 0xFFFF || chunk3 > 0x1FFF {
		return Payload{}, fmt.Errorf("%w: digit group out of range", ErrInvalid)
	}
	p := Payload{
		Discriminator: ShortDiscriminator(uint8(digit1&3<<2 | chunk2>>14)),
		Passcode:      uint32(chunk2&0x3FFF | chunk3<<14),
	}
	if p.Passcode == 0 {
		return Payload{}, fmt.Errorf("%w: passcode 0", ErrInvalid)
	}
	if long {
		vid, pid := num(s[10:15]), num(s[15:20])
		if vid > 0xFFFF || pid > 0xFFFF {
			return Payload{}, fmt.Errorf("%w: vendor or product ID over 65535", ErrInvalid)
		}
		p.VendorID, p.ProductID = uint16(vid), uint16(pid)
		p.Flow = FlowCustom
	}
	return p, nil
}

// num parses a run of digits already checked by the caller.
func num(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

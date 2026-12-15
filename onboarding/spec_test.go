package onboarding

// Examples and rules from the Matter Core Specification 1.6.1, section 5.1
// (and 5.7.3.3, 2.5.2-2.5.3, 3.9 where 5.1 refers to them).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// spec 5.1.5.3, TLV Examples: both byte strings.
func TestSpecTLVExamples(t *testing.T) {
	both := []byte{0x15, 0x2C, 0x81, 0x06, 0x56, 0x65, 0x6E, 0x64, 0x6F, 0x72, 0x2C, 0x00, 0x0A, 0x31, 0x32, 0x33,
		0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x18}
	common := []byte{0x15, 0x2C, 0x00, 0x0A, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x18}

	p := defaultPayload()
	p.SetSerialNumber("1234567890") // added first: the encoder still puts vendor elements first
	must(t, p.SetVendorString(0x81, "Vendor"))
	q := defaultPayload()
	q.SetSerialNumber("1234567890")

	for name, c := range map[string]struct {
		p    Payload
		want []byte
	}{"manufacturer and common": {p, both}, "common only": {q, common}} {
		got, err := c.p.encodeElements()
		must(t, err)
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s: % X, want % X", name, got, c.want)
		}
		els, err := decodeElements(c.want)
		must(t, err)
		back := defaultPayload()
		back.Elements = els
		if !back.Equal(&c.p) {
			t.Errorf("%s: decoded %+v", name, els)
		}
		s, err := c.p.QRCode()
		must(t, err)
		b, err := DecodeBase38(strings.TrimPrefix(s, QRPrefix))
		must(t, err)
		if !bytes.Equal(b[packedBytes:], c.want) {
			t.Errorf("%s: TLV data in the QR code % X", name, b[packedBytes:])
		}
	}
}

// spec 5.1.1.6 (range) and 5.1.7.1 (invalid passcodes).
func TestSpecPasscodes(t *testing.T) {
	invalid := []uint32{0, 11111111, 22222222, 33333333, 44444444, 55555555, 66666666, 77777777, 88888888, 99999999,
		12345678, 87654321, 0x5F5E0FF, 1<<passcodeBits - 1}
	for _, pin := range invalid {
		if ValidPasscode(pin) {
			t.Errorf("%08d valid", pin)
		}
		p := defaultPayload()
		p.Passcode = pin
		if _, err := p.QRCode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("QR code with passcode %08d: %v", pin, err)
		}
		if _, err := p.ManualCode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("manual code with passcode %08d: %v", pin, err)
		}
	}
	for _, pin := range []uint32{1, 0x5F5E0FE, 20202021} {
		if !ValidPasscode(pin) {
			t.Errorf("%08d invalid", pin)
		}
	}
}

// spec 5.1.7: 27 random bits, disallowed values rejected and drawn again.
func TestSpecRandomPasscode(t *testing.T) {
	var src bytes.Buffer
	for _, v := range []uint32{0, 11111111, 1<<passcodeBits - 1, 0xF8000000 | 20202021} {
		_ = binary.Write(&src, binary.LittleEndian, v)
	}
	p, err := RandomPasscode(&src)
	if err != nil || p != 20202021 {
		t.Errorf("got %d, %v; want 20202021", p, err)
	}
	if _, err := RandomPasscode(&src); err == nil {
		t.Error("empty source gave a passcode")
	}
}

// spec Table 61: the Base-38 alphabet by code.
func TestSpecBase38Alphabet(t *testing.T) {
	want := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-."
	if base38Alphabet != want {
		t.Fatalf("alphabet %q", base38Alphabet)
	}
	for code := range 38 {
		if base38Value(want[code]) != code {
			t.Errorf("code %d", code)
		}
	}
	for _, c := range "$%*+/ :abc" { // removed from the QR alphanumeric set, or not in it
		if base38Value(byte(c)) >= 0 {
			t.Errorf("%q accepted", c)
		}
	}
}

// spec 5.1.3.1, Method: 3 bytes to 5 characters, 2 to 4, 1 to 2, least significant first.
func TestSpecBase38Method(t *testing.T) {
	b := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	got := EncodeBase38(b)
	var want string
	for _, chunk := range [][]byte{b[0:3], b[3:6], b[6:7]} {
		v := uint32(0)
		for i, x := range chunk {
			v |= uint32(x) << (8 * i)
		}
		for range []int{0, 2, 4, 5}[len(chunk)] {
			want += string(base38Alphabet[v%38])
			v /= 38
		}
	}
	if got != want || len(got) != 5+5+2 {
		t.Errorf("got %q, want %q", got, want)
	}
}

// spec Tables 58 and 59: fields in order, each packed least significant bit first.
func TestSpecPacking(t *testing.T) {
	fields := []struct {
		name string
		bits int
		set  func(*Payload)
	}{
		{"version", versionBits, func(p *Payload) { p.Version = 1 }},
		{"vendor ID", vendorIDBits, func(p *Payload) { p.VendorID = 1 }},
		{"product ID", productIDBits, func(p *Payload) { p.ProductID = 1 }},
		{"custom flow", flowBits, func(p *Payload) { p.Flow = 1 }},
		{"discovery capabilities", capabilitiesBits, func(p *Payload) { p.Capabilities = 1 }},
		{"discriminator", discriminatorBits, func(p *Payload) { p.Discriminator.Value = 1 }},
		{"passcode", passcodeBits, func(p *Payload) { p.Passcode = 1 }},
	}
	offset := 0
	for _, f := range fields {
		p := Payload{HasCapabilities: true}
		f.set(&p)
		s, err := p.QRCodeUnchecked()
		must(t, err)
		b, err := DecodeBase38(strings.TrimPrefix(s, QRPrefix))
		must(t, err)
		want := make([]byte, packedBytes)
		want[offset/8] = 1 << (offset % 8)
		if !bytes.Equal(b, want) {
			t.Errorf("%s at bit %d: % X", f.name, offset, b)
		}
		offset += f.bits
	}
	if offset+paddingBits != 88 {
		t.Errorf("structure is %d bits", offset+paddingBits)
	}
	// Padding bits SHALL be 0: set one by hand.
	p := defaultPayload()
	s, _ := p.QRCode()
	b, _ := DecodeBase38(strings.TrimPrefix(s, QRPrefix))
	b[packedBytes-1] |= 0x10
	if _, err := ParseQRCode(QRPrefix + EncodeBase38(b)); !errors.Is(err, ErrInvalid) {
		t.Errorf("padding bit set: %v", err)
	}
}

// spec 5.1.3.2: the minimum payload is 22 characters (19 plus the prefix).
func TestSpecQRCodeMinimumLength(t *testing.T) {
	p := defaultPayload()
	s, err := p.QRCode()
	must(t, err)
	if len(s) != 22 {
		t.Errorf("%q is %d characters", s, len(s))
	}
}

// spec 5.1.3.2, Payload Limits: 255 characters per product, so 140 octets of TLV data.
func TestSpecPayloadLimit(t *testing.T) {
	for _, c := range []struct {
		tlvBytes int
		ok       bool
	}{{140, true}, {141, false}} {
		p := defaultPayload()
		// structure (2) + control, tag, length (3) + string
		must(t, p.SetVendorString(0x80, strings.Repeat("x", c.tlvBytes-5)))
		s, err := p.QRCode()
		if (err == nil) != c.ok {
			t.Errorf("%d octets of TLV: %q, %v", c.tlvBytes, s, err)
		}
		if c.ok && len(s) != MaxQRCodeLength {
			t.Errorf("%d octets of TLV: %d characters", c.tlvBytes, len(s))
		}
		if !c.ok {
			if _, err := p.QRCodeUnchecked(); err != nil {
				t.Errorf("unchecked: %v", err)
			}
		}
	}
}

// spec Table 60: bits 7..6 are reserved. Bit 0 is reserved too, but see CONFORMANCE.md.
func TestSpecDiscoveryCapabilities(t *testing.T) {
	for _, c := range []Capabilities{1 << 6, 1 << 7} {
		p := defaultPayload()
		p.Capabilities = CapOnNetwork | c
		if _, err := p.QRCode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("reserved bit 0x%02X: %v", uint8(c), err)
		}
		s, err := p.QRCodeUnchecked()
		must(t, err)
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse refuses reserved bit 0x%02X: %v", uint8(c), err)
		}
	}
}

// spec 5.1.1.1 and Table 59: QR code version SHALL be 000; Table 63: first digit 8 or 9 is a later version.
func TestSpecVersion(t *testing.T) {
	p := defaultPayload()
	p.Version = 1
	if _, err := p.QRCode(); !errors.Is(err, ErrInvalid) {
		t.Errorf("QR code version 1: %v", err)
	}
	s, err := p.QRCodeUnchecked()
	must(t, err)
	if _, err := Parse(s); !errors.Is(err, ErrInvalid) {
		t.Errorf("Parse of version 1: %v", err)
	}
	for _, first := range []string{"8", "9"} {
		for _, rest := range []string{"412950753", "4129507534536714526"} {
			code := first + rest + chipCheckChar(first+rest)
			if _, err := ParseManualCode(code); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: %v", code, err)
			}
		}
	}
}

// spec 2.5.2 Table 1 and 2.5.3, as connectedhomeip applies them to onboarding payloads.
func TestSpecVendorAndProductID(t *testing.T) {
	for _, c := range []struct {
		vid, pid uint16
		ok       bool
	}{{0, 0, true}, {0xFFF1, 0x8000, true}, {0xFFF4, 1, true}, {0xFFF5, 1, false}, {0xFFFF, 1, false}, {0xFFF1, 0, false}} {
		p := defaultPayload()
		p.VendorID, p.ProductID = c.vid, c.pid
		if err := p.ValidateQRCode(Produce); (err == nil) != c.ok {
			t.Errorf("VID 0x%04X PID 0x%04X: %v", c.vid, c.pid, err)
		}
	}
}

// spec Tables 63 and 64: digit groups computed from the 12-bit discriminator.
func TestSpecManualCodeLayout(t *testing.T) {
	for _, c := range []struct {
		disc     uint16
		pin      uint32
		flow     Flow
		vid, pid uint16
	}{
		{0x000, 1, FlowStandard, 0, 0},
		{0xFFF, 99999998, FlowStandard, 0, 0},
		{0xA1F, 20202021, FlowUserIntent, 0xFFF1, 0x8000},
		{0x3AB, 34567890, FlowCustom, 1, 65535},
	} {
		p := Payload{Discriminator: LongDiscriminator(c.disc), Passcode: c.pin, Flow: c.flow, VendorID: c.vid, ProductID: c.pid}
		got, err := p.ManualCode()
		must(t, err)
		vp := uint32(0)
		if c.flow != FlowStandard {
			vp = 1
		}
		want := fmt.Sprintf("%d%05d%04d", vp<<2|uint32(c.disc)>>10, (uint32(c.disc)&0x300)<<6|c.pin&0x3FFF, c.pin>>14)
		if vp == 1 {
			want += fmt.Sprintf("%05d%05d", c.vid, c.pid)
		}
		want += chipCheckChar(want)
		if got != want {
			t.Errorf("%+v: %s, want %s", c, got, want)
		}
		if first := got[0] - '0'; (vp == 0 && first > 3) || (vp == 1 && (first < 4 || first > 7)) {
			t.Errorf("%+v: first digit %d", c, first)
		}
	}
}

// spec 5.1.4.1, Custom Flow for Manual Pairing Code.
func TestSpecManualCodeCustomFlow(t *testing.T) {
	for _, c := range []struct {
		flow   Flow
		length int
		parsed Flow
	}{{FlowStandard, 11, FlowStandard}, {FlowUserIntent, 21, FlowCustom}, {FlowCustom, 21, FlowCustom}} {
		p := Payload{Discriminator: LongDiscriminator(3840), Passcode: 20202021, Flow: c.flow, VendorID: 0xFFF1, ProductID: 0x8000}
		s, err := p.ManualCode()
		must(t, err)
		if len(s) != c.length {
			t.Errorf("flow %d: %d digits", c.flow, len(s))
		}
		q, err := ParseManualCode(s)
		must(t, err)
		if q.Flow != c.parsed {
			t.Errorf("flow %d parsed as %d", c.flow, q.Flow)
		}
	}
}

// spec 5.1.4.2: dashes and spaces between digits are ignored.
func TestSpecCopyBetweenApplications(t *testing.T) {
	if got := NormalizeManualCode("1234-567-8910"); got != "12345678910" {
		t.Errorf("got %q", got)
	}
	for _, s := range []string{"3497-011-2332", "3497 011 2332", " 34970112332 ", "34970-1123-32"} {
		p, err := ParseManualCode(s)
		if err != nil || p.Passcode != 20202021 {
			t.Errorf("%q: %+v, %v", s, p, err)
		}
	}
}

// spec 5.1.6: payloads joined with '*', each with its own TLV data.
func TestSpecConcatenation(t *testing.T) {
	ps := make([]Payload, 4)
	for i := range ps {
		ps[i] = defaultPayload()
		ps[i].Discriminator.Value += uint16(i)
		ps[i].Passcode += uint32(i)
	}
	s, err := ConcatQRCode(ps...)
	must(t, err)
	if s != concatQRCode { // TestHelpers.h:47 describes how these payloads differ
		t.Errorf("got %q, want %q", s, concatQRCode)
	}
	for i := range ps {
		ps[i].SetSerialNumber(fmt.Sprintf("bulb%d", i+1))
	}
	s, err = ConcatQRCode(ps...)
	must(t, err)
	got, err := Parse(s)
	must(t, err)
	if len(got) != 4 {
		t.Fatalf("%d payloads", len(got))
	}
	for i := range got {
		if !got[i].Equal(&ps[i]) {
			t.Errorf("payload %d: %+v", i, got[i])
		}
	}
	if _, err := ConcatQRCode(); err == nil {
		t.Error("empty concatenation")
	}
	for _, bad := range []string{"MT:*", "MT:M5L90MP500K64J00000*", "MT:*M5L90MP500K64J00000"} {
		if _, err := ParseQRCode(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// spec 5.1.8, Table 66: NDEF URI record.
func TestSpecNFCRecord(t *testing.T) {
	b, err := NFCRecord(defaultQRCode)
	must(t, err)
	want := append([]byte{0xD1, 0x01, byte(1 + len(defaultQRCode)), 0x55, 0x00}, defaultQRCode...)
	if !bytes.Equal(b, want) {
		t.Errorf("% X", b)
	}
	ps, err := ParseNFCRecord(b)
	must(t, err)
	def := defaultPayload()
	if len(ps) != 1 || !ps[0].Equal(&def) {
		t.Errorf("got %+v", ps)
	}
	if _, err := NFCRecord("34970112332"); err == nil {
		t.Error("manual code in an NFC record")
	}
	if _, err := NFCRecord("MT:" + strings.Repeat("0", 252)); err == nil {
		t.Error("record over 255 bytes")
	}
	for _, bad := range [][]byte{b[:4], append([]byte{0x91}, b[1:]...), b[:len(b)-1], append(bytes.Clone(b), '0')} {
		if _, err := ParseNFCRecord(bad); err == nil {
			t.Errorf("% X parsed", bad)
		}
	}
}

// spec Table 65: types and ranges of Matter-common elements.
func TestSpecCommonElements(t *testing.T) {
	salt := tlv.Value{Tag: tlv.Context(TagPBKDFSalt), Kind: tlv.KindBytes, Bytes: make([]byte, 16)}
	iter := tlv.Value{Tag: tlv.Context(TagPBKDFIterations), Kind: tlv.KindUint, Uint: 1000}
	for _, c := range []struct {
		name    string
		els     []tlv.Value
		produce bool
		consume bool
	}{
		{"serial string 32", []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindString, Str: strings.Repeat("9", 32)}}, true, true},
		{"serial string 33", []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindString, Str: strings.Repeat("9", 33)}}, false, false},
		{"serial empty", []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindString}}, false, false},
		{"serial 8-byte uint", []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindUint, Uint: 1<<64 - 1}}, true, true},
		{"serial signed", []tlv.Value{{Tag: tlv.Context(0), Kind: tlv.KindInt, Int: 1}}, false, false},
		{"PBKDF salt and iterations", []tlv.Value{salt, iter}, true, true},
		{"PBKDF salt alone", []tlv.Value{salt}, false, false},
		{"PBKDF iterations alone", []tlv.Value{iter}, false, false},
		{"PBKDF iterations 999", []tlv.Value{salt, {Tag: iter.Tag, Kind: tlv.KindUint, Uint: 999}}, false, false},
		{"PBKDF iterations 100001", []tlv.Value{salt, {Tag: iter.Tag, Kind: tlv.KindUint, Uint: 100001}}, false, false},
		{"PBKDF salt 15 bytes", []tlv.Value{{Tag: salt.Tag, Kind: tlv.KindBytes, Bytes: make([]byte, 15)}, iter}, false, false},
		{"PBKDF salt 33 bytes", []tlv.Value{{Tag: salt.Tag, Kind: tlv.KindBytes, Bytes: make([]byte, 33)}, iter}, false, false},
		{"number of devices 1", []tlv.Value{{Tag: tlv.Context(3), Kind: tlv.KindUint, Uint: 1}}, true, true},
		{"number of devices 0", []tlv.Value{{Tag: tlv.Context(3), Kind: tlv.KindUint, Uint: 0}}, false, false},
		{"number of devices 256", []tlv.Value{{Tag: tlv.Context(3), Kind: tlv.KindUint, Uint: 256}}, false, false},
		{"commissioning timeout", []tlv.Value{{Tag: tlv.Context(4), Kind: tlv.KindUint, Uint: 900}}, true, true},
		{"commissioning timeout string", []tlv.Value{{Tag: tlv.Context(4), Kind: tlv.KindString, Str: "900"}}, false, false},
		{"reserved tag 0x05", []tlv.Value{{Tag: tlv.Context(5), Kind: tlv.KindUint, Uint: 1}}, false, true},
		{"reserved tag 0x7F", []tlv.Value{{Tag: tlv.Context(0x7F), Kind: tlv.KindBool, Bool: true}}, false, true},
		{"vendor structure", []tlv.Value{{Tag: tlv.Context(0x90), Kind: tlv.KindStruct, Children: []tlv.Value{{Tag: tlv.Context(1), Kind: tlv.KindNull}}}}, true, true},
	} {
		p := defaultPayload()
		p.Elements = c.els
		if err := p.ValidateQRCode(Produce); (err == nil) != c.produce {
			t.Errorf("%s: Produce: %v", c.name, err)
		}
		if err := p.ValidateQRCode(Consume); (err == nil) != c.consume {
			t.Errorf("%s: Consume: %v", c.name, err)
		}
		if c.consume {
			if !checkWriteRead(t, p, true) {
				t.Errorf("%s: write/read", c.name)
			}
		}
	}
}

// spec 5.1.5: elements live in one anonymous structure with context tags.
func TestSpecTLVContainer(t *testing.T) {
	for _, data := range [][]byte{
		{0x15},                               // unterminated
		{0x17, 0x18},                         // list, not structure
		{0x35, 0x01, 0x18},                   // tagged structure
		{0x15, 0x18, 0x15, 0x18},             // two structures
		{0x15, 0x18, 0x00, 0x01},             // trailing element
		{0x15, 0x44, 0x01, 0x00, 0x2A, 0x18}, // common profile tag inside
	} {
		b := append(make([]byte, packedBytes), data...)
		b[0] = 0x08 // vendor ID bit, anything valid
		if _, err := ParseQRCode(QRPrefix + EncodeBase38(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("% X: %v", data, err)
		}
	}
	p := defaultPayload()
	p.Elements = []tlv.Value{{Tag: tlv.CommonProfile(1), Kind: tlv.KindUint}}
	if _, err := p.QRCodeUnchecked(); !errors.Is(err, ErrInvalid) {
		t.Errorf("non-context tag encoded: %v", err)
	}
	if err := p.SetElement(tlv.Value{Tag: tlv.Anonymous(), Kind: tlv.KindNull}); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetElement with anonymous tag: %v", err)
	}
}

// spec 5.7.3.3: example payloads of a CommissioningCustomFlow URL with vid=FFF1&pid=1234.
func TestSpecCustomFlowURLExamples(t *testing.T) {
	var got []Payload
	for _, s := range []string{"MT:-MOA57ZU02IT2L2BJ00", "MT:-MOA5.GB00V68T62O10", "610403146665521046600"} {
		ps, err := Parse(s)
		if err != nil || len(ps) != 1 {
			t.Fatalf("%s: %v", s, err)
		}
		if ps[0].VendorID != 0xFFF1 || ps[0].ProductID != 0x1234 {
			t.Errorf("%s: VID 0x%04X PID 0x%04X", s, ps[0].VendorID, ps[0].ProductID)
		}
		got = append(got, ps[0])
	}
	// The manual code and the first QR code are the same device.
	if got[0].Passcode != got[2].Passcode || got[0].Discriminator.ShortValue() != got[2].Discriminator.ShortValue() || got[0].Flow != got[2].Flow {
		t.Errorf("QR %+v and manual %+v differ", got[0], got[2])
	}
}

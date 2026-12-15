package onboarding

// Ports of the connectedhomeip setup payload unit tests at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0 (src/setup_payload/tests,
// src/lib/support/verhoeff/tests); CONFORMANCE.md lists every test.

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// TestHelpers.h constants (lines 35-47).
const (
	optStringTag   = 0x82
	optStringValue = "myData"
	optIntTag      = 0x83
	optIntValue    = 12
	serialString   = "123456789"
	serialUint     = 123456789
	defaultQRCode  = "MT:M5L90MP500K64J00000"
	concatQRCode   = "MT:M5L90MP500K64J00000*M5L90U.D010K4J00000*M5L900CM02IX4J00000*M5L908OU03-85J00000"
)

// TestHelpers.h: GetDefaultPayload (line 49)
func defaultPayload() Payload {
	return Payload{
		VendorID: 12, ProductID: 1, Flow: FlowStandard,
		HasCapabilities: true, Capabilities: CapSoftAP,
		Discriminator: LongDiscriminator(128), Passcode: 2048,
	}
}

// TestHelpers.h: GetDefaultPayloadWithSerialNumber (line 64)
func defaultPayloadWithSerial() Payload {
	p := defaultPayload()
	p.SetSerialNumber(serialString)
	return p
}

// TestHelpers.h: GetDefaultPayloadWithOptionalDefaults (line 72)
func defaultPayloadWithOptionalDefaults(t *testing.T) Payload {
	p := defaultPayloadWithSerial()
	must(t, p.SetVendorString(optStringTag, optStringValue))
	must(t, p.SetVendorInt(optIntTag, optIntValue))
	return p
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestHelpers.h: CheckWriteRead (line 140)
func checkWriteRead(t *testing.T, in Payload, allowInvalid bool) bool {
	t.Helper()
	gen := in.QRCode
	if allowInvalid {
		gen = in.QRCodeUnchecked
	}
	s, err := gen()
	if err != nil {
		t.Logf("generate: %v", err)
		return false
	}
	out, err := ParseQRCode(s)
	if err != nil || len(out) != 1 {
		t.Logf("parse %q: %v", s, err)
		return false
	}
	return in.Equal(&out[0])
}

// TestHelpers.h: toBinaryRepresentation (line 82); bits from the last byte down, fields split by spaces.
func toBinaryRepresentation(t *testing.T, qr string) string {
	b, err := DecodeBase38(strings.TrimPrefix(qr, QRPrefix))
	must(t, err)
	var s string
	for i := len(b) - 1; i >= 0; i-- {
		s += fmt.Sprintf("%08b", b[i])
	}
	pos := len(s)
	for _, w := range []int{versionBits, vendorIDBits, productIDBits, flowBits, capabilitiesBits, discriminatorBits, passcodeBits, paddingBits} {
		pos -= w
		s = s[:pos] + " " + s[pos:]
	}
	return s
}

// --- TestQRCode.cpp ---

func TestCHIPQRCodeRendezvousFlags(t *testing.T) { // TestQRCode.cpp:39
	for _, c := range []Capabilities{
		0, CapSoftAP, CapBLE, CapOnNetwork, CapWiFiPAF, CapNFC,
		CapSoftAP | CapOnNetwork, CapBLE | CapOnNetwork, CapWiFiPAF | CapOnNetwork, CapBLE | CapNFC,
		CapBLE | CapSoftAP | CapOnNetwork, CapWiFiPAF | CapSoftAP | CapOnNetwork, CapWiFiPAF | CapBLE | CapOnNetwork,
		CapWiFiPAF | CapBLE | CapSoftAP | CapOnNetwork, CapWiFiPAF | CapBLE | CapSoftAP | CapOnNetwork | CapNFC,
	} {
		p := defaultPayload()
		p.Capabilities = c
		if !checkWriteRead(t, p, false) {
			t.Errorf("capabilities 0x%02X: write/read failed", uint8(c))
		}
	}
}

func TestCHIPQRCodeCommissioningFlow(t *testing.T) { // TestQRCode.cpp:101
	for _, f := range []Flow{FlowStandard, FlowUserIntent, FlowCustom} {
		p := defaultPayload()
		p.Flow = f
		if !checkWriteRead(t, p, false) {
			t.Errorf("flow %d: write/read failed", f)
		}
	}
}

func TestCHIPQRCodeMaximumValues(t *testing.T) { // TestQRCode.cpp:115
	p := defaultPayload()
	p.Version = 1<<versionBits - 1
	p.VendorID, p.ProductID = 0xFFFF, 0xFFFF
	p.Flow = FlowCustom
	p.Capabilities = CapWiFiPAF | CapBLE | CapSoftAP | CapOnNetwork | CapNFC
	p.Discriminator = LongDiscriminator(1<<discriminatorBits - 1)
	p.Passcode = 1<<passcodeBits - 1
	if !checkWriteRead(t, p, true) {
		t.Error("write/read of maximum values failed")
	}
}

func TestCHIPQRCodePayloadByteArrayRep(t *testing.T) { // TestQRCode.cpp:132
	p := defaultPayload()
	s, err := p.QRCode()
	must(t, err)
	want := " 0000 000000000000000100000000000 000010000000 00000001 00 0000000000000001 0000000000001100 000"
	if got := toBinaryRepresentation(t, s); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCHIPQRCodePayloadBase38Rep(t *testing.T) { // TestQRCode.cpp:140
	p := defaultPayload()
	s, err := p.QRCode()
	must(t, err)
	if s != defaultQRCode {
		t.Errorf("got %q, want %q", s, defaultQRCode)
	}
}

func TestCHIPQRCodeBase38(t *testing.T) { // TestQRCode.cpp:153
	enc := []struct {
		line int
		in   []byte
		want string
	}{
		{161, []byte{}, ""},
		{164, []byte{10}, "A0"},
		{167, []byte{10, 10}, "OT10"},
		{170, []byte{10, 10, 10}, "-N.B0"},
		{196, []byte{10, 10, 0}, "OT100"},
		{200, []byte{10, 10, 40}, "Y6V91"},
		{204, []byte{10, 10, 41}, "KL0B1"},
		{208, []byte{10, 10, 255}, "Q-M08"},
		{215, []byte{35}, "Z0"},
		{221, []byte{255, 0}, "R600"},
		{228, []byte{46, 0, 0}, "81000"},
		{235, []byte{255}, "R6"},
		{241, []byte{255, 255}, "NE71"},
		{248, []byte{255, 255, 255}, "PLS18"},
		{253, []byte("Hello World!"), "KKHF3W2S013OPM3EJX11"},
	}
	for _, c := range enc {
		if got := EncodeBase38(c.in); got != c.want {
			t.Errorf("line %d: EncodeBase38(%v) = %q, want %q", c.line, c.in, got, c.want)
		}
	}

	dec := []struct {
		line int
		in   string
		want []byte
		err  error
	}{
		{257, "KKHF3W2S013OPM3EJX11", []byte("Hello World!"), nil},
		{267, "A0", []byte{10}, nil},
		{272, "", []byte{}, nil},
		{300, "R6", []byte{255}, nil},
		{302, "S6", nil, ErrInvalid},
		{303, "S600", []byte{0, 1}, nil},
		{305, "NE71", []byte{255, 255}, nil},
		{307, "OE71", nil, ErrInvalid},
		{308, "OE710", []byte{0, 0, 1}, nil},
		{310, "PLS18", []byte{255, 255, 255}, nil},
		{312, "QLS18", nil, ErrInvalid},
	}
	// Invalid characters, lines 276-297.
	for _, s := range []string{"0\x01", "\x010", "[0", "0[", " 0", "!0", "\"0", "#0", "$0", "%0", "&0", "'0",
		"(0", ")0", "*0", "+0", ",0", ";0", "<0", "=0", ">0", "@0"} {
		dec = append(dec, struct {
			line int
			in   string
			want []byte
			err  error
		}{276, s, nil, ErrSyntax})
	}
	for _, c := range dec {
		got, err := DecodeBase38(c.in)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("line %d: DecodeBase38(%q) error %v, want %v", c.line, c.in, err, c.err)
			}
			continue
		}
		if err != nil || string(got) != string(c.want) {
			t.Errorf("line %d: DecodeBase38(%q) = %v, %v; want %v", c.line, c.in, got, err, c.want)
		}
	}
}

func TestCHIPQRCodeBitsetLen(t *testing.T) { // TestQRCode.cpp:315
	if packedBits%8 != 0 {
		t.Errorf("packed structure is %d bits, not whole bytes", packedBits)
	}
}

func TestCHIPQRCodeSetupPayloadVerify(t *testing.T) { // TestQRCode.cpp:320
	p := defaultPayload()
	if err := p.ValidateQRCode(Produce); err != nil {
		t.Errorf("line 323: default payload: %v", err)
	}

	q := p
	q.Flow = FlowCustom
	if err := q.ValidateQRCode(Produce); err != nil {
		t.Errorf("line 328: custom flow: %v", err)
	}
	q.Flow = 1 << flowBits
	if q.ValidateQRCode(Produce) == nil {
		t.Error("line 331: flow 4 accepted")
	}

	q = p
	q.Version = 1 << versionBits
	if q.ValidateQRCode(Produce) == nil {
		t.Error("line 336: version 8 accepted")
	}

	q = p
	q.Capabilities = (CapBLE | CapSoftAP | CapOnNetwork | CapWiFiPAF | CapNFC | CapThread) + 1
	if q.ValidateQRCode(Produce) == nil {
		t.Error("line 345: unknown capability accepted in Produce mode")
	}
	if err := q.ValidateQRCode(Consume); err != nil {
		t.Errorf("line 347: unknown capability in Consume mode: %v", err)
	}
	q.Capabilities = 0xFF
	if err := q.ValidateQRCode(Consume); err != nil {
		t.Errorf("line 349: capabilities 0xFF in Consume mode: %v", err)
	}
	q.HasCapabilities = false
	if q.ValidateQRCode(Consume) == nil {
		t.Error("line 352: missing capabilities accepted in Consume mode")
	}

	q = p
	q.Passcode = 1 << passcodeBits
	if q.ValidateQRCode(Produce) == nil {
		t.Error("line 357: passcode 1<<27 accepted")
	}
}

func TestCHIPQRCodeInvalidPayloads(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"TestInvalidQRCodePayload_WrongCharacterSet (line 360)", defaultQRCode[:len(defaultQRCode)-1] + " "},
		{"TestInvalidQRCodePayload_WrongLength (line 373)", defaultQRCode[:len(defaultQRCode)-1]},
	}
	for _, c := range cases {
		ps, err := ParseQRCode(c.in)
		if err == nil {
			t.Errorf("%s: %q parsed", c.name, c.in)
		}
		var p Payload
		if len(ps) > 0 {
			p = ps[0]
		}
		if p.ValidateQRCode(Produce) == nil {
			t.Errorf("%s: payload after a failed parse is valid", c.name)
		}
	}
}

// TestQRCode.cpp:386: the single-payload parser refuses a concatenated code.
func TestCHIPQRCodeConcatenatedWrongAPI(t *testing.T) {
	p, err := parseQRContent(strings.TrimPrefix(concatQRCode, QRPrefix))
	if err == nil {
		t.Fatal("concatenated content parsed as one payload")
	}
	if p.ValidateQRCode(Produce) == nil {
		t.Error("payload after a failed parse is valid")
	}
}

func TestCHIPQRCodePayloadEquality(t *testing.T) { // TestQRCode.cpp:396, 404
	p, q := defaultPayload(), defaultPayload()
	if !p.Equal(&q) {
		t.Error("line 401: equal payloads differ")
	}
	q.Discriminator = LongDiscriminator(28)
	q.Passcode = 121233
	if p.Equal(&q) {
		t.Error("line 412: different payloads are equal")
	}
}

func TestCHIPQRCodeToPayloadGeneration(t *testing.T) { // TestQRCode.cpp:415
	p := defaultPayload()
	s, err := p.QRCode()
	must(t, err)
	out, err := ParseQRCode(s)
	must(t, err)
	if len(out) != 1 {
		t.Fatalf("%d payloads", len(out))
	}
	if err := out[0].ValidateQRCode(Produce); err != nil {
		t.Error(err)
	}
	if !p.Equal(&out[0]) {
		t.Errorf("got %+v, want %+v", out[0], p)
	}
}

func TestCHIPQRCodeGenerateInvalid(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Payload)
	}{
		{"TestGenerateWithShortDiscriminatorInvalid (line 437)", func(p *Payload) { p.Discriminator = ShortDiscriminator(1) }},
		{"TestGenerateWithoutRendezvousInformation (line 456)", func(p *Payload) { p.HasCapabilities = false }},
	}
	for _, c := range cases {
		p := defaultPayload()
		if err := p.ValidateQRCode(Produce); err != nil {
			t.Fatalf("%s: default payload: %v", c.name, err)
		}
		c.change(&p)
		if p.ValidateQRCode(Produce) == nil {
			t.Errorf("%s: valid", c.name)
		}
		if _, err := p.QRCode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: QRCode error %v, want ErrInvalid", c.name, err)
		}
		if _, err := p.QRCodeUnchecked(); err != nil {
			t.Errorf("%s: QRCodeUnchecked: %v", c.name, err)
		}
	}
}

func TestCHIPQRCodeExtractPayload(t *testing.T) { // TestQRCode.cpp:475
	for _, c := range [][2]string{
		{"MT:ABC", "ABC"}, {"MT:", ""}, {"H:", ""}, {"ASMT:", ""}, {"Z%MT:ABC%", "ABC"}, {"Z%MT:ABC", "ABC"},
		{"%Z%MT:ABC", "ABC"}, {"%Z%MT:ABC%", "ABC"}, {"%Z%MT:ABC%DDD", "ABC"}, {"%Z%MT:ABC*DEF*GHI%DDD", "ABC*DEF*GHI"},
		{"%Z*WX%MT:ABC*DEF*GHI%DDD*EEE", "ABC*DEF*GHI"}, {"MT:ABC%DDD", "ABC"}, {"MT:ABC%", "ABC"}, {"%MT:", ""},
		{"%MT:%", ""}, {"A%", ""}, {"MT:%", ""}, {"%MT:ABC", "ABC"}, {"ABC", ""},
	} {
		if got := ExtractQRCode(c[0]); got != c[1] {
			t.Errorf("ExtractQRCode(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestCHIPQRCodePopulatePayloads(t *testing.T) {
	for _, c := range []struct {
		line int
		in   string
		ok   bool
	}{
		{501, "", false},                       // TestPopulatePayloadsInvalidValues
		{508, "AT:M5L90MP500K64J00000", false}, // not starting with MT:
		{520, "MT:M5L90MP500W-GT68D20", true},  // TestPopulatePayloadsMarginalValues: passcode 111111111 parses
		{527, "MT:M5L90MP500K64J00000*M5L90MP500W-GT68D20", true},
		{534, "MT:M5L90MP500W-GT68D20*M5L90MP500K64J00000", true},
	} {
		_, err := ParseQRCode(c.in)
		if (err == nil) != c.ok {
			t.Errorf("line %d: ParseQRCode(%q) error %v, want ok=%v", c.line, c.in, err, c.ok)
		}
	}
}

func TestCHIPQRCodePopulatePayloadsSinglePayload(t *testing.T) { // TestQRCode.cpp:540
	ps, err := ParseQRCode(defaultQRCode)
	must(t, err)
	want := defaultPayload()
	if len(ps) != 1 || !ps[0].Equal(&want) {
		t.Errorf("got %+v", ps)
	}
}

// TestQRCode.cpp:553 TestParseMultiplePayloads and TestSetupPayload.cpp:82 TestFromStringMultiplePayloads.
func TestCHIPQRCodeParseMultiplePayloads(t *testing.T) {
	for name, parse := range map[string]func(string) ([]Payload, error){"ParseQRCode": ParseQRCode, "Parse": Parse} {
		ps, err := parse(concatQRCode)
		must(t, err)
		if len(ps) != 4 {
			t.Fatalf("%s: %d payloads", name, len(ps))
		}
		for i := range ps {
			want := defaultPayload()
			want.Discriminator.Value += uint16(i)
			want.Passcode += uint32(i)
			if !ps[i].Equal(&want) {
				t.Errorf("%s: payload %d = %+v, want %+v", name, i, ps[i], want)
			}
		}
	}
}

// --- TestManualCode.cpp ---

// TestManualCode.cpp: GetDefaultPayload (line 73)
func defaultManualPayload() Payload {
	return Payload{Passcode: 12345679, Discriminator: LongDiscriminator(2560)}
}

// chipCheckChar is Verhoeff10::ComputeCheckChar: the digit, or NUL for a non-digit input.
func chipCheckChar(s string) string {
	c, ok := verhoeffCheckDigit(s)
	if !ok {
		return "\x00"
	}
	return string(c)
}

// TestManualCode.cpp: CheckGenerator (line 44)
func checkGenerator(p Payload, expected string, allowInvalid bool) bool {
	gen := p.ManualCode
	if allowInvalid {
		gen = p.ManualCodeUnchecked
	}
	got, err := gen()
	if err != nil {
		return false
	}
	if expected != "" {
		expected += chipCheckChar(expected)
	}
	return got == expected
}

func TestCHIPManualCodeDecimalRepresentation(t *testing.T) {
	cases := []struct {
		name         string
		change       func(*Payload)
		want         string
		allowInvalid bool
		ok           bool
	}{
		{"PartialPayload (line 82)", func(*Payload) {}, "2412950753", false, true},
		{"PartialPayload_RequiresCustomFlow (line 91)", func(p *Payload) { p.Flow = FlowCustom }, "64129507530000000000", false, true},
		{"FullPayloadWithZeros (line 101)", func(p *Payload) { p.Flow, p.VendorID, p.ProductID = FlowCustom, 1, 1 }, "64129507530000100001", false, true},
		{"FullPayloadWithoutZeros_DoesNotRequireCustomFlow (line 113)", func(p *Payload) { p.VendorID, p.ProductID = 45367, 14526 }, "2412950753", false, true},
		{"FullPayloadWithoutZeros (line 124)", func(p *Payload) { p.Flow, p.VendorID, p.ProductID = FlowCustom, 45367, 14526 }, "64129507534536714526", false, true},
		{"AllZeros (line 189)", func(p *Payload) { *p = Payload{Discriminator: LongDiscriminator(0)} }, "", false, false},
		{"AllOnes (line 200)", func(p *Payload) {
			*p = Payload{Passcode: 0x7FFFFFF, Discriminator: LongDiscriminator(0xFFF), Flow: FlowCustom, VendorID: 65535, ProductID: 65535}
		}, "76553581916553565535", true, true},
	}
	for _, c := range cases {
		p := defaultManualPayload()
		c.change(&p)
		if got := checkGenerator(p, c.want, c.allowInvalid); got != c.ok {
			t.Errorf("TestDecimalRepresentation_%s: CheckGenerator = %v, want %v", c.name, got, c.ok)
		}
	}
}

// TestManualCode.cpp: assertPayloadValues (line 136)
func assertPayloadValues(t *testing.T, where string, p Payload, pin uint32, d Discriminator, vid, pid uint16) {
	t.Helper()
	if p.Passcode != pin || p.Discriminator != d || p.VendorID != vid || p.ProductID != pid {
		t.Errorf("%s: got pin %d disc %+v vid %d pid %d; want %d %+v %d %d", where, p.Passcode, p.Discriminator, p.VendorID, p.ProductID, pin, d, vid, pid)
	}
}

func generateAndParse(t *testing.T, p Payload) Payload {
	t.Helper()
	s, err := p.ManualCode()
	must(t, err)
	out, err := ParseManualCode(s)
	must(t, err)
	return out
}

func TestCHIPManualCodeGenerateAndParserLongDiscriminator(t *testing.T) { // TestManualCode.cpp:146
	p := defaultManualPayload()
	p.Discriminator = LongDiscriminator(0xa1f)
	assertPayloadValues(t, "line 163", generateAndParse(t, p), p.Passcode, ShortDiscriminator(0xa), p.VendorID, p.ProductID)

	p.VendorID, p.ProductID, p.Flow = 1, 1, FlowCustom
	p.Discriminator = LongDiscriminator(0xb1f)
	assertPayloadValues(t, "line 184", generateAndParse(t, p), p.Passcode, ShortDiscriminator(0xb), p.VendorID, p.ProductID)
}

func TestCHIPManualCodePayloadParserFullPayload(t *testing.T) { // TestManualCode.cpp:222
	for _, c := range []struct {
		line     int
		digits   string
		pin      uint32
		disc     uint8
		vid, pid uint16
	}{
		{227, "63610875354536714526", 123456780, 0xa, 45367, 14526},
		{237, "6361-0875-3545-3671-4526", 123456780, 0xa, 45367, 14526},
		{245, "52927623630456200032", 38728284, 0x5, 4562, 32},
		{253, "40000100000000100001", 1, 0, 1, 1},
	} {
		s := c.digits + chipCheckChar(strings.ReplaceAll(c.digits, "-", ""))
		p, err := ParseManualCode(s)
		if err != nil {
			t.Errorf("line %d: %q: %v", c.line, s, err)
			continue
		}
		assertPayloadValues(t, fmt.Sprintf("line %d", c.line), p, c.pin, ShortDiscriminator(c.disc), c.vid, c.pid)
	}
}

func TestCHIPManualCodeGenerateAndParser(t *testing.T) {
	full := defaultManualPayload()
	full.VendorID, full.ProductID, full.Flow = 1, 1, FlowCustom
	for name, p := range map[string]Payload{"FullPayload (line 262)": full, "PartialPayload (line 282)": defaultManualPayload()} {
		out := generateAndParse(t, p)
		assertPayloadValues(t, name, out, p.Passcode, ShortDiscriminator(p.Discriminator.ShortValue()), p.VendorID, p.ProductID)
	}
}

func TestCHIPManualCodePayloadParserPartialPayload(t *testing.T) { // TestManualCode.cpp:299
	for _, c := range []struct {
		line   int
		digits string
		length int
		check  bool
		pin    uint32
		disc   uint8
	}{
		{305, "2361087535", 11, true, 123456780, 0xa},
		{316, "236-108753-5", 13, true, 123456780, 0xa},
		{325, "0000010000", 11, true, 1, 0},
		{334, "63610875350000000000", 21, true, 123456780, 0xa},
		{344, "0033407535", 11, false, 0, 0},           // no discriminator
		{351, "63610875350000014526", 21, false, 0, 0}, // no vid
		{358, "63610875354536700000", 21, false, 0, 0}, // no pid
	} {
		s := c.digits + chipCheckChar(strings.ReplaceAll(c.digits, "-", ""))
		if len(s) != c.length {
			t.Errorf("line %d: length %d", c.line, len(s))
		}
		p, err := ParseManualCode(s)
		if err != nil {
			t.Errorf("line %d: %q: %v", c.line, s, err)
			continue
		}
		if c.check {
			assertPayloadValues(t, fmt.Sprintf("line %d", c.line), p, c.pin, ShortDiscriminator(c.disc), 0, 0)
		}
	}
}

func TestCHIPManualCodeReadWrite(t *testing.T) {
	long := defaultManualPayload()
	long.Flow, long.VendorID, long.ProductID = FlowCustom, 1, 1
	for name, in := range map[string]Payload{"TestShortCodeReadWrite (line 365)": defaultManualPayload(), "TestLongCodeReadWrite (line 382)": long} {
		out := generateAndParse(t, in)
		in.Discriminator = ShortDiscriminator(in.Discriminator.ShortValue())
		if !in.Equal(&out) {
			t.Errorf("%s: got %+v, want %+v", name, out, in)
		}
	}
}

func TestCHIPManualCodePayloadParserInvalidEntry(t *testing.T) { // TestManualCode.cpp:412
	for _, c := range []struct {
		line int
		in   string
		err  error
	}{
		{418, "" + chipCheckChar(""), ErrLength},
		{424, "24184.2196" + chipCheckChar("24184.2196"), ErrSyntax},
		{430, "2456" + chipCheckChar("2456"), ErrLength},
		{436, "123456789123456785671" + chipCheckChar("123456789123456785671"), ErrLength},
		{442, "12749875380" + chipCheckChar("12749875380"), ErrLength},
		{448, "23456789123456785610" + chipCheckChar("23456789123456785610"), ErrLength},
		{453, "2327680000" + chipCheckChar("2327680000"), ErrInvalid}, // passcode 0
		{458, "02684354589", ErrCheckDigit},
	} {
		p, err := ParseManualCode(c.in)
		if !errors.Is(err, c.err) {
			t.Errorf("line %d: ParseManualCode(%q) error %v, want %v", c.line, c.in, err, c.err)
		}
		if p.Passcode != 0 || p.Discriminator.Value != 0 || p.VendorID != 0 || p.ProductID != 0 {
			t.Errorf("line %d: payload not empty after error: %+v", c.line, p)
		}
	}
}

func TestCHIPManualCodeCheckDecimalStringValidity(t *testing.T) { // TestManualCode.cpp:463
	for _, s := range []string{"", "1"} { // lines 470, 474: too short for a check digit
		if len(s) >= 2 && verhoeffValid(s) {
			t.Errorf("%q valid", s)
		}
	}
	for _, s := range []string{"10109", "0000"} { // lines 478, 484
		if !verhoeffValid(s + chipCheckChar(s)) {
			t.Errorf("%q with its check digit is not valid", s)
		}
	}
}

func TestCHIPManualCodeShortCodeCharLengths(t *testing.T) { // TestManualCode.cpp:556
	digits := func(bits int) int { return int(math.Ceil(math.Log10(math.Pow(2, float64(bits))))) }
	short := digits(1 + passcodeBits + 4)
	if short != ManualCodeShortLength-1 {
		t.Errorf("short code: %d digits", short)
	}
	if digits(vendorIDBits) != 5 || digits(productIDBits) != 5 {
		t.Error("vendor or product ID is not 5 digits")
	}
	if short+5+5 != ManualCodeLongLength-1 {
		t.Errorf("long code: %d digits", short+10)
	}
}

// --- TestQRCodeTLV.cpp ---

func TestCHIPQRCodeTLVOptionalDataAddRemove(t *testing.T) { // TestQRCodeTLV.cpp:38
	p := defaultPayload()
	if len(p.VendorElements()) != 0 {
		t.Fatal("line 45: not empty")
	}
	must(t, p.SetVendorString(optStringTag, optStringValue))
	if len(p.VendorElements()) != 1 {
		t.Error("line 51")
	}
	must(t, p.SetVendorInt(optIntTag, optIntValue))
	if len(p.VendorElements()) != 2 {
		t.Error("line 57")
	}
	must(t, p.RemoveElement(optStringTag))
	if len(p.VendorElements()) != 1 {
		t.Error("line 63")
	}
	must(t, p.RemoveElement(optIntTag))
	if len(p.VendorElements()) != 0 {
		t.Error("line 69")
	}
	if !errors.Is(p.RemoveElement(optStringTag), ErrNotFound) || !errors.Is(p.RemoveElement(optIntTag), ErrNotFound) {
		t.Error("lines 71, 77: removing a missing element succeeded")
	}
	if len(p.VendorElements()) != 0 {
		t.Error("line 81")
	}
}

func TestCHIPQRCodeTLVSimpleWriteRead(t *testing.T) { // TestQRCodeTLV.cpp:84 (write), 100 (read)
	in := defaultPayload()
	s, err := in.QRCode()
	must(t, err)
	if s != defaultQRCode {
		t.Errorf("got %q", s)
	}
	out, err := ParseQRCode(s)
	must(t, err)
	if !in.Equal(&out[0]) {
		t.Errorf("got %+v", out[0])
	}
}

func TestCHIPQRCodeTLVOptionalTagValues(t *testing.T) { // TestQRCodeTLV.cpp:117
	p := defaultPayload()
	for _, tag := range []uint8{optStringTag, 0x80, 0x82} {
		if err := p.SetVendorString(tag, optStringValue); err != nil {
			t.Errorf("vendor tag 0x%02X: %v", tag, err)
		}
	}
	for _, tag := range []uint8{127, 0} {
		if err := p.SetVendorString(tag, optStringValue); !errors.Is(err, ErrInvalid) {
			t.Errorf("common tag %d as vendor data: %v", tag, err)
		}
	}
}

func TestCHIPQRCodeTLVSerialNumberAddRemove(t *testing.T) { // TestQRCodeTLV.cpp:138
	p := defaultPayload()
	if _, ok := p.SerialNumber(); ok {
		t.Error("line 143: serial number present")
	}
	if !errors.Is(p.RemoveSerialNumber(), ErrNotFound) {
		t.Error("line 144")
	}
	p.SetSerialNumber(serialString)
	if sn, ok := p.SerialNumber(); !ok || sn != serialString {
		t.Errorf("line 147: %q %v", sn, ok)
	}
	p.SetSerialNumberUint(serialUint)
	if sn, ok := p.SerialNumber(); !ok || sn != "123456789" {
		t.Errorf("line 151: %q %v", sn, ok)
	}
	must(t, p.RemoveSerialNumber())
	if _, ok := p.SerialNumber(); ok {
		t.Error("line 155")
	}
	if !errors.Is(p.RemoveSerialNumber(), ErrNotFound) {
		t.Error("line 156")
	}
}

// TestQRCodeTLV.cpp:159 and 182: only the encoding succeeds here; the buffer variants do not exist.
func TestCHIPQRCodeTLVOptionalDataWrite(t *testing.T) {
	p := defaultPayload()
	p.SetSerialNumber("1")
	if _, err := p.QRCode(); err != nil {
		t.Errorf("TestOptionalDataWriteSerial: %v", err)
	}
	q := defaultPayloadWithOptionalDefaults(t)
	if _, err := q.QRCode(); err != nil {
		t.Errorf("TestOptionalDataWrite: %v", err)
	}
}

func TestCHIPQRCodeTLVOptionalDataRead(t *testing.T) {
	serial := defaultPayload()
	must(t, serial.SetElement(tlv.Value{Tag: tlv.Context(TagSerialNumber), Kind: tlv.KindString, Str: serialString}))
	if !checkWriteRead(t, serial, false) {
		t.Error("TestOptionalDataReadSerial (line 203): string serial")
	}
	serial.SetSerialNumberUint(serialUint)
	if !checkWriteRead(t, serial, false) {
		t.Error("TestOptionalDataReadSerial (line 206): numeric serial")
	}

	vint := defaultPayload()
	must(t, vint.SetVendorInt(optIntTag, optIntValue))
	if !checkWriteRead(t, vint, false) {
		t.Error("TestOptionalDataReadVendorInt (line 210)")
	}

	vstr := defaultPayload()
	must(t, vstr.SetVendorString(optStringTag, optStringValue))
	if !checkWriteRead(t, vstr, false) {
		t.Error("TestOptionalDataReadVendorString (line 218)")
	}

	if !checkWriteRead(t, defaultPayloadWithOptionalDefaults(t), false) {
		t.Error("TestOptionalDataRead (line 226)")
	}
}

// --- TestSetupPayload.cpp ---

func TestCHIPSetupPayloadFromStringInvalidValues(t *testing.T) { // TestSetupPayload.cpp:33
	for _, s := range []string{
		"",
		"MT:M5L90MP500W-GT68D20", // passcode 111111111
		"01120767810",
		"MT:M5L90MP500K64J00000*M5L90MP500W-GT68D20",
		"MT:M5L90MP500W-GT68D20*M5L90MP500K64J00000",
		"AT:M5L90MP500K64J00000",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) succeeded", s)
		}
	}
}

func TestCHIPSetupPayloadFromStringNumericCode(t *testing.T) { // TestSetupPayload.cpp:52
	ps, err := Parse("00204800002")
	must(t, err)
	def := defaultPayload()
	if len(ps) != 1 || !ps[0].Discriminator.Short || ps[0].Discriminator.ShortValue() != def.Discriminator.ShortValue() || ps[0].Passcode != def.Passcode {
		t.Errorf("got %+v", ps)
	}
}

func TestCHIPSetupPayloadFromStringSinglePayload(t *testing.T) { // TestSetupPayload.cpp:68
	ps, err := Parse(defaultQRCode)
	must(t, err)
	def := defaultPayload()
	if len(ps) != 1 || !ps[0].Equal(&def) {
		t.Errorf("got %+v", ps)
	}
}

// --- src/lib/support/verhoeff/tests/TestVerhoeff.cpp ---

func TestCHIPVerhoeff(t *testing.T) { // TestVerhoeff.cpp:26
	for _, c := range [][2]string{{"236", "3"}, {"0", "4"}, {"11111", "5"}, {"4356678912349008", "7"}, {"78324562830019274123748", "4"}, {"", "0"}} {
		if got := chipCheckChar(c[0]); got != c[1] {
			t.Errorf("check digit of %q = %q, want %q", c[0], got, c[1])
		}
	}
	for _, s := range []string{"123451", "0987652", "150"} {
		if !verhoeffValid(s) {
			t.Errorf("%q not valid", s)
		}
	}
	for _, c := range [][2]string{{"236", "8"}, {"0", "1"}, {"11111", "7"}} {
		if chipCheckChar(c[0]) == c[1] {
			t.Errorf("check digit of %q is %q", c[0], c[1])
		}
	}
	for _, s := range []string{"123456", "0987651", "157"} {
		if verhoeffValid(s) {
			t.Errorf("%q valid", s)
		}
	}
	for _, c := range [][2]string{{"12345", "13245"}, {"1122334455", "1122334545"}, {"1234567890", "1234567809"}, {"12345", "14325"}, {"876543", "678543"}} {
		if chipCheckChar(c[0]) == chipCheckChar(c[1]) {
			t.Errorf("transposition %q / %q not detected", c[0], c[1])
		}
	}
	for _, s := range []string{"123F4567", "0A", "I", "23.4"} {
		if chipCheckChar(s) != "\x00" {
			t.Errorf("%q has a check digit", s)
		}
	}
}

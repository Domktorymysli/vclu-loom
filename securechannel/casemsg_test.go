package securechannel

// Ports of the CASE message parsing and encoding tests of TestCASESession.cpp at
// 3e201930b3019c69194a6cc46f3505584dffdde0; each case names its Params struct and line.

import (
	"bytes"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// field is one member written by the tests' Encode*Helper: an octet string of n bytes whose
// first byte is first (the rest zero), or an unsigned integer.
type field struct {
	tag   uint8
	n     int
	first byte
	uint  bool
	v     uint64
}

func octets(tag uint8, n int, first byte) field { return field{tag: tag, n: n, first: first} }
func uintField(tag uint8, v uint64) field       { return field{tag: tag, uint: true, v: v} }

// helperTLV is Encode*Helper<Params>: profile tags for *WrongTags, the future-proof element
// (77 at the given tag) when future > 0, and the end of the structure unless noEnd.
func helperTLV(t *testing.T, fields []field, wrongTags bool, future uint8, noEnd bool) []byte {
	t.Helper()
	tag := func(n uint8) tlv.Tag {
		if wrongTags {
			return tlv.CommonProfile(uint32(n))
		}
		return tlv.Context(n)
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	for _, f := range fields {
		if f.uint {
			w.Uint(tag(f.tag), f.v)
			continue
		}
		b := make([]byte, f.n)
		if f.n > 0 {
			b[0] = f.first
		}
		w.OctetString(tag(f.tag), b)
	}
	if future > 0 {
		w.Uint(tag(future), 77)
	}
	w.End()
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if noEnd {
		b = b[:len(b)-1]
	}
	return b
}

type parseCase struct {
	name      string
	line      int
	fields    []field
	wrongTags bool
	future    uint8
	noEnd     bool
	ok        bool
}

// TestCASESession.cpp:1349 Sigma1Params and :1630-1736, Sigma1ParsingTest :1738.
func TestCHIPSigma1Parsing(t *testing.T) {
	base := func(random, dest, pub int, sid uint64, resID, mic int) []field {
		f := []field{octets(1, random, 1), uintField(2, sid), octets(3, dest, 2), octets(4, pub, 3)}
		if resID > 0 {
			f = append(f, octets(6, resID, 4))
		}
		if mic > 0 {
			f = append(f, octets(7, mic, 5))
		}
		return f
	}
	cases := []parseCase{
		{"Sigma1Params", 1349, base(32, 32, 65, 0, 0, 0), false, 0, false, true},
		{"Sigma1NoStructEnd", 1635, base(32, 32, 65, 0, 0, 0), false, 0, true, false},
		{"Sigma1WrongTags", 1640, base(32, 32, 65, 0, 0, 0), true, 0, false, false},
		{"Sigma1TooLongRandom", 1645, base(33, 32, 65, 0, 0, 0), false, 0, false, false},
		{"Sigma1TooShortRandom", 1650, base(31, 32, 65, 0, 0, 0), false, 0, false, false},
		{"Sigma1TooLongDest", 1655, base(32, 33, 65, 0, 0, 0), false, 0, false, false},
		{"Sigma1TooShortDest", 1660, base(32, 31, 65, 0, 0, 0), false, 0, false, false},
		{"Sigma1TooLongPubkey", 1665, base(32, 32, 66, 0, 0, 0), false, 0, false, false},
		{"Sigma1TooShortPubkey", 1670, base(32, 32, 64, 0, 0, 0), false, 0, false, false},
		{"Sigma1WithResumption", 1675, base(32, 32, 65, 0, 16, 16), false, 0, false, true},
		{"Sigma1TooLongResumptionId", 1681, base(32, 32, 65, 0, 17, 16), false, 0, false, false},
		{"Sigma1TooShortResumptionId", 1687, base(32, 32, 65, 0, 15, 16), false, 0, false, false},
		{"Sigma1TooLongResumeMIC", 1693, base(32, 32, 65, 0, 17, 16), false, 0, false, false}, // as CHIP: the ID is the long one
		{"Sigma1TooShortResumeMIC", 1699, base(32, 32, 65, 0, 16, 15), false, 0, false, false},
		{"Sigma1WithResumptionIdNoResumeMIC", 1705, base(32, 32, 65, 0, 16, 0), false, 0, false, false},
		{"Sigma1WithResumeMICNoResumptionId", 1711, base(32, 32, 65, 0, 0, 16), false, 0, false, false},
		{"Sigma1SessionIdMax", 1717, base(32, 32, 65, 0xFFFF, 0, 0), false, 0, false, true},
		{"Sigma1SessionIdTooBig", 1722, base(32, 32, 65, 0x10000, 0, 0), false, 0, false, false},
		{"Sigma1FutureProofTlvElement", 1727, base(32, 32, 65, 0, 0, 0), false, 11, false, true},
		{"Sigma1FutureProofTlvElementNoStructEnd", 1732, base(32, 32, 65, 0, 0, 0), false, 11, true, false},
	}
	for _, c := range cases {
		m, err := DecodeSigma1(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && m.Resumption() != (len(c.fields) == 6) {
			t.Errorf("%s (:%d): sessionResumptionRequested %v", c.name, c.line, m.Resumption())
		}
	}
}

// TestCASESession.cpp:1767 EncodeSigma1Test: no public key fails; round trips without and with resumption.
func TestCHIPEncodeSigma1(t *testing.T) {
	random, _ := mcrypto.DRBG(32)
	dest := append([]byte{0xDE, 0xAD}, make([]byte, 30)...)
	m := Sigma1{InitiatorRandom: random, InitiatorSessionID: 7315, DestinationID: dest, SessionParams: dm.Some(DefaultSessionParameters())}
	if _, err := m.Encode(); err == nil {
		t.Fatal("encoded without a public key")
	}
	key, _ := mcrypto.GenerateKey()
	m.InitiatorEphPubKey = key.PublicKey()
	check := func(m Sigma1) {
		t.Helper()
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeSigma1(b)
		if err != nil || !bytes.Equal(got.InitiatorRandom, m.InitiatorRandom) || got.InitiatorSessionID != 7315 ||
			!bytes.Equal(got.DestinationID, dest) || !bytes.Equal(got.InitiatorEphPubKey, m.InitiatorEphPubKey) ||
			!bytes.Equal(got.ResumptionID, m.ResumptionID) || !bytes.Equal(got.InitiatorResumeMIC, m.InitiatorResumeMIC) ||
			got.Resumption() != m.Resumption() || got.SessionParams.Or(SessionParameters{}).MRP() != exchange.DefaultSessionParams() {
			t.Fatalf("round trip %+v, %v", got, err)
		}
	}
	check(m)
	m.ResumptionID, _ = mcrypto.DRBG(16)
	m.InitiatorResumeMIC, _ = mcrypto.DRBG(16)
	check(m)
}

// TestCASESession.cpp:1869 Sigma2Params and :1962-2024, Sigma2ParsingTest :2026.
func TestCHIPSigma2Parsing(t *testing.T) {
	base := func(random int, sid uint64, pub, enc int) []field {
		return []field{octets(1, random, 1), uintField(2, sid), octets(3, pub, 2), octets(4, enc, 3)}
	}
	cases := []parseCase{
		{"Sigma2Params", 1869, base(32, 0, 65, 17), false, 0, false, true},
		{"Sigma2NoStructEnd", 1967, base(32, 0, 65, 17), false, 0, true, false},
		{"Sigma2WrongTags", 1972, base(32, 0, 65, 17), true, 0, false, false},
		{"Sigma2TooLongRandom", 1977, base(33, 0, 65, 17), false, 0, false, false},
		{"Sigma2TooShortRandom", 1982, base(31, 0, 65, 17), false, 0, false, false},
		{"Sigma2SessionIdMax", 1987, base(32, 0xFFFF, 65, 17), false, 0, false, true},
		{"Sigma2SessionIdTooBig", 1992, base(32, 0x10000, 65, 17), false, 0, false, false},
		{"Sigma2TooLongPubkey", 1996, base(32, 0, 66, 17), false, 0, false, false},
		{"Sigma2TooShortPubkey", 2001, base(32, 0, 64, 17), false, 0, false, false},
		{"Sigma2TooLongEncrypted2", 2006, base(32, 0, 65, maxEncrypted2+1), false, 0, false, false},
		{"Sigma2TooShortEncrypted2", 2010, base(32, 0, 65, 16), false, 0, false, false},
		{"Sigma2FutureProofTlvElement", 2015, base(32, 0, 65, 17), false, 11, false, true},
		{"Sigma2FutureProofTlvElementNoStructEnd", 2020, base(32, 0, 65, 17), false, 11, true, false},
	}
	for _, c := range cases {
		m, err := DecodeSigma2(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && (m.ResponderRandom[0] != 1 || len(m.ResponderRandom) != 32 || uint64(m.ResponderSessionID) != c.fields[1].v ||
			m.ResponderEphPubKey[0] != 2 || len(m.Encrypted2) != 17 || m.Encrypted2[0] != 3) {
			t.Errorf("%s (:%d): fields %+v", c.name, c.line, m)
		}
	}
	if maxEncrypted2 != 1030 || maxEncrypted3 != 1010 {
		t.Fatalf("kMaxMsgR2SignedEncLen %d, kMaxMsgR3SignedEncLen %d", maxEncrypted2, maxEncrypted3)
	}
}

// TestCASESession.cpp:2048 EncodeSigma2Test: no public key or no encrypted data fails; round trip.
func TestCHIPEncodeSigma2(t *testing.T) {
	random, _ := mcrypto.DRBG(32)
	key, _ := mcrypto.GenerateKey()
	mrp := SessionParameters{IdleInterval: dm.Some[uint32](100), ActiveInterval: dm.Some[uint32](200), ActiveThreshold: dm.Some[uint16](4000)}
	m := Sigma2{ResponderRandom: random, ResponderSessionID: 7315, ResponderEphPubKey: key.PublicKey(),
		Encrypted2: make([]byte, 100+16), SessionParams: dm.Some(mrp)}
	for _, bad := range []Sigma2{
		{ResponderRandom: random, Encrypted2: m.Encrypted2},
		{ResponderRandom: random, ResponderEphPubKey: m.ResponderEphPubKey},
		{ResponderRandom: random, ResponderEphPubKey: m.ResponderEphPubKey, Encrypted2: make([]byte, 16)},
	} {
		if _, err := bad.Encode(); err == nil {
			t.Fatal("bad Sigma2 encoded")
		}
	}
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSigma2(b)
	if err != nil || !bytes.Equal(got.ResponderRandom, random) || got.ResponderSessionID != 7315 ||
		!bytes.Equal(got.ResponderEphPubKey, m.ResponderEphPubKey) || got.SessionParams.Or(SessionParameters{}).MRP() != mrp.MRP() {
		t.Fatalf("round trip %+v, %v", got, err)
	}
}

// TestCASESession.cpp:2145 Sigma2ResumeParams and :2227-2281, ParseSigma2Resume :2283.
func TestCHIPParseSigma2Resume(t *testing.T) {
	base := func(id, mic int, sid uint64) []field {
		return []field{octets(1, id, 1), octets(2, mic, 2), uintField(3, sid)}
	}
	cases := []parseCase{
		{"Sigma2ResumeParams", 2145, base(16, 16, 0), false, 0, false, true},
		{"Sigma2ResumeNoStructEnd", 2232, base(16, 16, 0), false, 0, true, false},
		{"Sigma2ResumeWrongTags", 2237, base(16, 16, 0), true, 0, false, false},
		{"Sigma2ResumeTooLongResumptionID", 2242, base(17, 16, 0), false, 0, false, false},
		{"Sigma2ResumeTooShortResumptionID", 2247, base(15, 16, 0), false, 0, false, false},
		{"Sigma2ResumeTooLongResumeMIC", 2252, base(16, 17, 0), false, 0, false, false},
		{"Sigma2ResumeTooShortResumeMIC", 2257, base(16, 15, 0), false, 0, false, false},
		{"Sigma2ResumeSessionIdMax", 2262, base(16, 16, 0xFFFF), false, 0, false, true},
		{"Sigma2ResumeSessionIdTooBig", 2267, base(16, 16, 0x10000), false, 0, false, false},
		{"Sigma2ResumeFutureProofTlvElement", 2272, base(16, 16, 0), false, 11, false, true},
		{"Sigma2ResumeFutureProofTlvElementNoStructEnd", 2277, base(16, 16, 0), false, 11, true, false},
	}
	for _, c := range cases {
		m, err := DecodeSigma2Resume(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && (m.ResumptionID[0] != 1 || m.Sigma2ResumeMIC[0] != 2 || uint64(m.ResponderSessionID) != c.fields[2].v) {
			t.Errorf("%s (:%d): fields %+v", c.name, c.line, m)
		}
	}
}

// TestCASESession.cpp:2303 EncodeSigma2ResumeTest: round trip with MRP parameters.
func TestCHIPEncodeSigma2Resume(t *testing.T) {
	id, _ := mcrypto.DRBG(16)
	mic, _ := mcrypto.DRBG(16)
	mrp := SessionParameters{IdleInterval: dm.Some[uint32](100), ActiveInterval: dm.Some[uint32](200), ActiveThreshold: dm.Some[uint16](4000)}
	b, err := (&Sigma2Resume{ResumptionID: id, Sigma2ResumeMIC: mic, ResponderSessionID: 7315, SessionParams: dm.Some(mrp)}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSigma2Resume(b)
	if err != nil || !bytes.Equal(got.ResumptionID, id) || !bytes.Equal(got.Sigma2ResumeMIC, mic) || got.ResponderSessionID != 7315 ||
		got.SessionParams.Or(SessionParameters{}).MRP() != mrp.MRP() {
		t.Fatalf("round trip %+v, %v", got, err)
	}
}

// TestCASESession.cpp:2954 Sigma2TBEDataParams and :3048-3101, ParseSigma2TBEData :3103.
func TestCHIPParseSigma2TBEData(t *testing.T) {
	base := func(noc, icac, sig, id int) []field {
		return []field{octets(1, noc, 1), octets(2, icac, 2), octets(3, sig, 3), octets(4, id, 4)}
	}
	cases := []parseCase{
		{"Sigma2TBEDataParams", 2954, base(400, 400, 64, 16), false, 0, false, true},
		{"Sigma2TBENoStructEnd", 3053, base(400, 400, 64, 16), false, 0, true, false},
		{"Sigma2TBEWrongTags", 3058, base(400, 400, 64, 16), true, 0, false, false},
		{"Sigma2TBETooLongNOC", 3063, base(401, 400, 64, 16), false, 0, false, false},
		{"Sigma2TBETooLongICAC", 3068, base(400, 401, 64, 16), false, 0, false, false},
		{"Sigma2TBETooLongSignature", 3073, base(400, 400, 65, 16), false, 0, false, false},
		{"Sigma2TBETooShortSignature", 3077, base(400, 400, 63, 16), false, 0, false, false},
		{"Sigma2TBETooLongResumptionID", 3082, base(400, 400, 64, 17), false, 0, false, false},
		{"Sigma2TBETooShortResumptionID", 3087, base(400, 400, 64, 15), false, 0, false, false},
		{"Sigma2TBEFutureProofTlvElement", 3092, base(400, 400, 64, 16), false, 11, false, true},
		{"Sigma2TBEFutureProofTlvElementNoStructEnd", 3097, base(400, 400, 64, 16), false, 11, true, false},
	}
	for _, c := range cases {
		m, err := DecodeTBEData2(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && (len(m.NOC) != 400 || m.NOC[0] != 1 || m.ICAC[0] != 2 || m.Signature[0] != 3 || m.ResumptionID[0] != 4) {
			t.Errorf("%s (:%d): fields", c.name, c.line)
		}
	}
}

// TestCASESession.cpp:3130 Sigma3Params and :3203-3236, Sigma3ParsingTest :3238.
func TestCHIPSigma3Parsing(t *testing.T) {
	base := func(enc int) []field { return []field{octets(1, enc, 1)} }
	cases := []parseCase{
		{"Sigma3Params", 3130, base(17), false, 0, false, true},
		{"Sigma3NoStructEnd", 3208, base(17), false, 0, true, false},
		{"Sigma3WrongTags", 3213, base(17), true, 0, false, false},
		{"Sigma3TooLongEncrypted3", 3218, base(maxEncrypted3 + 1), false, 0, false, false},
		{"Sigma3TooShortEncrypted3", 3222, base(16), false, 0, false, false},
		{"Sigma3FutureProofTlvElement", 3227, base(17), false, 7, false, true},
		{"Sigma3FutureProofTlvElementNoStructEnd", 3232, base(17), false, 7, true, false},
	}
	for _, c := range cases {
		m, err := DecodeSigma3(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && (len(m.Encrypted3) != 17 || m.Encrypted3[0] != 1) {
			t.Errorf("%s (:%d): fields", c.name, c.line)
		}
	}
}

// TestCASESession.cpp:3254 Sigma3TBEDataParams and :3339-3382, ParseSigma3TBEData :3384.
func TestCHIPParseSigma3TBEData(t *testing.T) {
	base := func(noc, icac, sig int) []field {
		return []field{octets(1, noc, 1), octets(2, icac, 2), octets(3, sig, 3)}
	}
	cases := []parseCase{
		{"Sigma3TBEDataParams", 3254, base(400, 400, 64), false, 0, false, true},
		{"Sigma3TBENoStructEnd", 3344, base(400, 400, 64), false, 0, true, false},
		{"Sigma3TBEWrongTags", 3349, base(400, 400, 64), true, 0, false, false},
		{"Sigma3TBETooLongNOC", 3354, base(401, 400, 64), false, 0, false, false},
		{"Sigma3TBETooLongICAC", 3359, base(400, 401, 64), false, 0, false, false},
		{"Sigma3TBETooLongSignature", 3364, base(400, 400, 65), false, 0, false, false},
		{"Sigma3TBETooShortSignature", 3368, base(400, 400, 63), false, 0, false, false},
		{"Sigma3TBEFutureProofTlvElement", 3373, base(400, 400, 64), false, 11, false, true},
		{"Sigma3TBEFutureProofTlvElementNoStructEnd", 3378, base(400, 400, 64), false, 11, true, false},
	}
	for _, c := range cases {
		m, err := DecodeTBEData3(helperTLV(t, c.fields, c.wrongTags, c.future, c.noEnd))
		if (err == nil) != c.ok {
			t.Errorf("%s (:%d): %v", c.name, c.line, err)
			continue
		}
		if c.ok && (m.NOC[0] != 1 || len(m.ICAC) != 400 || m.ICAC[0] != 2 || m.Signature[0] != 3 || m.ResumptionID != nil) {
			t.Errorf("%s (:%d): fields", c.name, c.line)
		}
	}
}

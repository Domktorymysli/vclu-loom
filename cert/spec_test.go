package cert

// Rules and examples of Matter Core Specification 1.6.1 chapter 6 and 4.3.2.2 (vectors
// copied, sections cited).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func hx(s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}

// Spec 6.5.15.1-3: the same RCAC, ICAC and NOC in X.509 (PEM bodies) and Matter TLV.
var specRCACDER = hx(`3082019d30820143a003020102020859eaa632947f541c300a06082a8648ce3d04030230223120301e060a2b0601040182a27c01040c1043414341434143413030303030303031301e170d3230313031353134323334335a170d3430313031353134323334325a30223120301e060a2b0601040182a27c01040c10434143414341434130303030303030313059301306072a8648ce3d020106082a8648ce3d030107034200041353a3b3ef1da708c4908048014e407d5990ce22bc4eb33e9a5acb25a85603eba6dcd8213666a4e44f5aca13eb767fafa7dcdddc33411f82a30b543dd1d24ba8a3633061300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e0416041413af81ab37374b2ed2a9649b12b7a3a4287e151d301f0603551d2304183016801413af81ab37374b2ed2a9649b12b7a3a4287e151d300a06082a8648ce3d04030203480030450220458164466c8f195abc0abb7c6cb5a27a83f41d37f8d53beec520abd2a0da0509022100b8a7c25c042e30cf64dc30fe334e120019664e515049134f5781238444fc7531`)

var specRCACTLV = hx(`
15 30 01 08 59 ea a6 32 94 7f 54 1c 24 02 01 37 03 27 14 01 00 00 00 ca
ca ca ca 18 26 04 ef 17 1b 27 26 05 6e b5 b9 4c 37 06 27 14 01 00 00 00
ca ca ca ca 18 24 07 01 24 08 01 30 09 41 04 13 53 a3 b3 ef 1d a7 08 c4
90 80 48 01 4e 40 7d 59 90 ce 22 bc 4e b3 3e 9a 5a cb 25 a8 56 03 eb a6
dc d8 21 36 66 a4 e4 4f 5a ca 13 eb 76 7f af a7 dc dd dc 33 41 1f 82 a3
0b 54 3d d1 d2 4b a8 37 0a 35 01 29 01 18 24 02 60 30 04 14 13 af 81 ab
37 37 4b 2e d2 a9 64 9b 12 b7 a3 a4 28 7e 15 1d 30 05 14 13 af 81 ab 37
37 4b 2e d2 a9 64 9b 12 b7 a3 a4 28 7e 15 1d 18 30 0b 40 45 81 64 46 6c
8f 19 5a bc 0a bb 7c 6c b5 a2 7a 83 f4 1d 37 f8 d5 3b ee c5 20 ab d2 a0
da 05 09 b8 a7 c2 5c 04 2e 30 cf 64 dc 30 fe 33 4e 12 00 19 66 4e 51 50
49 13 4f 57 81 23 84 44 fc 75 31 18`)

var specICACDER = hx(`3082019d30820143a00302010202082db444855641aedf300a06082a8648ce3d04030230223120301e060a2b0601040182a27c01040c1043414341434143413030303030303031301e170d3230313031353134323334335a170d3430313031353134323334325a30223120301e060a2b0601040182a27c01030c10434143414341434130303030303030333059301306072a8648ce3d020106082a8648ce3d03010703420004c5d0861bb8f90c405c12314e4c5ebeea939f72774bcc33239e2f59f6f46af8dc7d4682a0e3ccc646e6df29ea86bf562ae720a898337d383f32c0a09e416019eaa3633061300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e041604145352d7059e9c15a508906862864801a29f1f41d3301f0603551d2304183016801413af81ab37374b2ed2a9649b12b7a3a4287e151d300a06082a8648ce3d0403020348003045022100841a06d43b5e9fecd24e87b1244eb51c6a2cf20d9b5e6ba07f11e6002f7e0ca302204e32a602c3609d0092d348bdbd198a114646bd41cf103783641ae25e3f23fd26`)

var specICACTLV = hx(`153001082db444855641aedf2402013703271401000000cacacaca182604ef171b2726056eb5b94c3706271303000000cacacaca1824070124080130094104c5d0861bb8f90c405c12314e4c5ebeea939f72774bcc33239e2f59f6f46af8dc7d4682a0e3ccc646e6df29ea86bf562ae720a898337d383f32c0a09e416019ea370a35012901182402603004145352d7059e9c15a508906862864801a29f1f41d330051413af81ab37374b2ed2a9649b12b7a3a4287e151d18300b40841a06d43b5e9fecd24e87b1244eb51c6a2cf20d9b5e6ba07f11e6002f7e0ca34e32a602c3609d0092d348bdbd198a114646bd41cf103783641ae25e3f23fd2618`)

var specNOCDER = hx(`308201e030820186a00302010202083efcff1702b9a17a300a06082a8648ce3d04030230223120301e060a2b0601040182a27c01030c1043414341434143413030303030303033301e170d3230313031353134323334335a170d3430313031353134323334325a30443120301e060a2b0601040182a27c01010c10444544454445444530303031303030313120301e060a2b0601040182a27c01050c10464142303030303030303030303031443059301306072a8648ce3d020106082a8648ce3d030107034200049a2a216fb39dd6b6fa211b835c89e3e6afb66c14f75831954f9ff4f7a3f0112c8a0d8eaf29c653294d48eee0708a032cca39393c3a7b46f181aea078fead8383a38183308180300c0603551d130101ff04023000300e0603551d0f0101ff04040302078030200603551d250101ff0416301406082b0601050507030206082b06010505070301301d0603551d0e041604149f55a26b7e4303e60883e913bf94f4fb5e2a6161301f0603551d230418301680145352d7059e9c15a508906862864801a29f1f41d3300a06082a8648ce3d040302034800304502207955c202630b4ba4d5912526322fdf28f89edfe5af9c0e572bd8a14aaabb4d12022100b83ca17c7b05fb164b77d79c529613316bcfd17895e4b2a4f2404b9817327159`)

var specNOCTLV = hx(`153001083efcff1702b9a17a2402013703271303000000cacacaca182604ef171b2726056eb5b94c3706271101000100dededede27151d0000000000b0fa18240701240801300941049a2a216fb39dd6b6fa211b835c89e3e6afb66c14f75831954f9ff4f7a3f0112c8a0d8eaf29c653294d48eee0708a032cca39393c3a7b46f181aea078fead8383370a3501280118240201360304020401183004149f55a26b7e4303e60883e913bf94f4fb5e2a61613005145352d7059e9c15a508906862864801a29f1f41d318300b407955c202630b4ba4d5912526322fdf28f89edfe5af9c0e572bd8a14aaabb4d12b83ca17c7b05fb164b77d79c529613316bcfd17895e4b2a4f2404b981732715918`)

func TestSpecExampleCertificates(t *testing.T) {
	for _, tc := range []struct {
		name     string
		der, tlv []byte
	}{{"6.5.15.1 RCAC", specRCACDER, specRCACTLV}, {"6.5.15.2 ICAC", specICACDER, specICACTLV}, {"6.5.15.3 NOC", specNOCDER, specNOCTLV}} {
		if der, err := ConvertTLVToDER(tc.tlv); err != nil || !bytes.Equal(der, tc.der) {
			t.Errorf("%s TLV to DER: %v", tc.name, err)
		}
		if b, err := ConvertDERToTLV(tc.der); err != nil || !bytes.Equal(b, tc.tlv) {
			t.Errorf("%s DER to TLV: %v", tc.name, err)
		}
	}
}

// Spec 4.3.2.2 example.
func TestSpecCompressedFabricID(t *testing.T) {
	root := hx(`04 4a 9f 42 b1 ca 48 40 d3 72 92 bb c7 f6 a7 e1 1e 22 20 0c 97 6f c9 00 db c9 8a 7a 38 3a 64 1c
		b8 25 4a 2e 56 d4 e2 95 a8 47 94 3b 4e 38 97 c4 a7 73 e9 30 27 7b 4d 9f be de 8a 05 26 86 bf ac fa`)
	if got, err := CompressedFabricID(root, 0x2906C908D115D362); err != nil || got != 0x87E1B004E235A130 {
		t.Fatalf("%X %v", got, err)
	}
}

// Spec 6.1.1: uppercase hex of exactly twice the maximal length; spec 6.5.6.4: DN examples.
func TestSpecMatterDN(t *testing.T) {
	for _, tc := range []struct {
		a    Attr
		want string
	}{
		{Attr{Tag: AttrMatterNodeID, Value: 0x0123456789ABCDEF}, "0123456789ABCDEF"},
		{Attr{Tag: AttrMatterNOCCAT, Value: 0xAA33CC}, "00AA33CC"},
	} {
		der := DN{tc.a}.encodeDER()
		if !bytes.HasSuffix(der, []byte(tc.want)) {
			t.Errorf("%v: %x", tc.a, der)
		}
		dn, err := parseDNDER(der[2:])
		if err != nil || !dn.Equal(DN{tc.a}) {
			t.Errorf("%v: back %v %v", tc.a, dn, err)
		}
		lower := bytes.ToLower(der)
		copy(lower, der[:len(der)-len(tc.want)])
		if bytes.Equal(lower, der) {
			continue
		}
		if _, err := parseDNDER(lower[2:]); err == nil {
			t.Errorf("%v: lowercase hex accepted", tc.a)
		}
	}
	node, fabric := Attr{Tag: AttrMatterNodeID, Value: 0x0102030405060708}, Attr{Tag: AttrMatterFabricID, Value: 0xFAB000000000001D}
	cat := func(v uint64) Attr { return Attr{Tag: AttrMatterNOCCAT, Value: v} }
	for _, tc := range []struct {
		dn   DN
		typ  Type
		fail bool
	}{
		{DN{node, fabric}, TypeNode, false},
		{DN{{Tag: AttrCommonName, String: "NOC Example"}, node, fabric, cat(0xABCD0002)}, TypeNode, false},
		{DN{cat(0xABCD0004), node, cat(0xABCE0018), fabric, cat(0xABCF0002)}, TypeNode, false},
		{DN{node, fabric, cat(0xABCD0004), cat(0xABCD0002)}, 0, true},
		{DN{{Tag: AttrMatterRCACID, Value: 0xCA0000000000001D}}, TypeRoot, false},
		{DN{{Tag: AttrMatterRCACID, Value: 0xCA0000000000001D}, fabric, {Tag: AttrCommonName, String: "ROOT CA HOME 3"}}, TypeRoot, false},
		{DN{{Tag: AttrCommonName, String: "Acme Vendor Verification"}, {Tag: AttrMatterVVSID, Value: 0xEFFF001199887766}}, TypeVIDVerificationSigner, false},
		{DN{node}, 0, true},                          // NOC needs a fabric ID
		{DN{node, {Tag: AttrMatterRCACID}}, 0, true}, // contradicting identifiers (6.5.14)
	} {
		typ, err := tc.dn.Type()
		if tc.fail != (err != nil) || (!tc.fail && typ != tc.typ) {
			t.Errorf("%v: %v %v", tc.dn, typ, err)
		}
	}
	if validAttr(cat(0xABCD0000)) || validAttr(Attr{Tag: AttrMatterFabricID}) || validAttr(Attr{Tag: AttrMatterNodeID, Value: 0xFFFFFFF000000000}) {
		t.Error("CAT version 0, fabric ID 0 or a non-operational node ID accepted")
	}
}

// Spec 6.5.7 and RFC 5280 4.1.2.5: 0 is 99991231235959Z; 2050 and later are GeneralizedTime.
func TestSpecValidityEncoding(t *testing.T) {
	for _, tc := range []struct {
		s        uint32
		notAfter bool
		want     string
	}{
		{0, true, "18 0f 39 39 39 39 31 32 33 31 32 33 35 39 35 39 5a"},
		{0, false, "17 0d 30 30 30 31 30 31 30 30 30 30 30 30 5a"},
		{0x271B17EF, false, "17 0d 32 30 31 30 31 35 31 34 32 33 34 33 5a"},
		{1577923200, false, "18 0f 32 30 35 30 30 31 30 31 30 30 30 30 30 30 5a"}, // 2050-01-01
	} {
		der := encodeTimeDER(tc.s, tc.notAfter)
		if !bytes.Equal(der, hx(tc.want)) {
			t.Errorf("%d: %x", tc.s, der)
		}
		if s, err := parseTimeDER(&derReader{der}, tc.notAfter); err != nil || s != tc.s {
			t.Errorf("%d: back %d %v", tc.s, s, err)
		}
	}
	for _, bad := range []string{
		"18 0f 32 30 34 39 31 32 33 31 32 33 35 39 35 39 5a", // GeneralizedTime before 2050
		"17 0d 39 39 30 31 30 31 30 30 30 30 30 30 5a",       // 1999, before epoch-s
		"17 0d 32 31 30 32 33 30 30 30 30 30 30 30 5a",       // 30 February
		"17 0b 32 31 30 31 30 31 30 30 30 30 5a",             // no seconds
	} {
		if _, err := parseTimeDER(&derReader{hx(bad)}, false); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := parseTimeDER(&derReader{hx("18 0f 39 39 39 39 31 32 33 31 32 33 35 39 35 39 5a")}, false); err == nil {
		t.Error("not-before 99991231235959Z accepted")
	}
}

// Spec 6.5.14: a sample of invalid certificates, built from the 6.5.15.3 NOC.
func TestSpecInvalidCertificates(t *testing.T) {
	mutate := func(f func(c *Cert)) error {
		c, err := ParseTLV(specNOCTLV)
		if err != nil {
			t.Fatal(err)
		}
		f(c)
		_, err = c.EncodeTLV()
		return err
	}
	for name, f := range map[string]func(*Cert){
		"serial 21 octets":      func(c *Cert) { c.SerialNumber = append([]byte{1}, make([]byte, 20)...) },
		"SKID 19 octets":        func(c *Cert) { c.ext(ExtSubjectKeyID).KeyID = c.SubjectKeyID()[:19] },
		"undefined key purpose": func(c *Cert) { c.ext(ExtExtendedKeyUsage).KeyPurposes = []KeyPurpose{7} },
		"undefined usage bit":   func(c *Cert) { c.ext(ExtKeyUsage).KeyUsage = 0x200 },
		"extension twice":       func(c *Cert) { c.Extensions = append(c.Extensions, c.Extensions[0]) },
		"6 RDNs":                func(c *Cert) { c.Subject = append(c.Subject, c.Subject[0], c.Subject[0], c.Subject[0], c.Subject[0]) },
		"path length on a leaf": func(c *Cert) { c.ext(ExtBasicConstraints).PathLen = 0 },
	} {
		if err := mutate(f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Elements out of order: swap not-before (26 04) and not-after (26 05).
	b := bytes.Clone(specNOCTLV)
	i := bytes.Index(b, hx("26 04 ef 17 1b 27 26 05"))
	b[i+1], b[i+7] = 5, 4
	if _, err := ParseTLV(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("out of order: %v", err)
	}
	// sig-algo 2 is not defined in Table 86.
	b = bytes.Clone(specNOCTLV)
	b[bytes.Index(b, hx("24 02 01"))+2] = 2
	if _, err := ParseTLV(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("sig-algo 2: %v", err)
	}
	c, _ := ParseTLV(specNOCTLV)
	c.Extensions = append(c.Extensions, Extension{Kind: ExtFuture, PathLen: -1})
	// A Matter extension disguised as a future extension would not round-trip.
	c.Extensions[len(c.Extensions)-1].Raw = hx("30 0c 06 03 55 1d 13 01 01 ff 04 02 30 00")
	if _, err := c.EncodeTLV(); !errors.Is(err, ErrInvalid) {
		t.Errorf("basic constraints as future extension: %v", err)
	}
	// A future extension is copied as is in both directions (6.5.11.6).
	c.Extensions[len(c.Extensions)-1].Raw = hx("30 0c 06 03 55 1d 11 04 05 30 03 82 01 2a")
	b, err := c.EncodeTLV()
	if err != nil {
		t.Fatal(err)
	}
	der, err := ConvertTLVToDER(b)
	if err != nil || !bytes.Contains(der, c.Extensions[len(c.Extensions)-1].Raw) {
		t.Fatalf("future extension to DER: %v", err)
	}
	if back, err := ConvertDERToTLV(der); err != nil || !bytes.Equal(back, b) {
		t.Errorf("future extension back to TLV: %v", err)
	}
}

// Hand-built certificates with out-of-range values are refused, not a panic.
func TestBuiltCertificatesNeverPanic(t *testing.T) {
	c, _ := ParseTLV(specNOCTLV)
	c.tbs = nil
	c.ext(ExtExtendedKeyUsage).KeyPurposes = []KeyPurpose{200}
	if _, err := c.TBS(); !errors.Is(err, ErrInvalid) {
		t.Errorf("key purpose 200: %v", err)
	}
	c, _ = ParseTLV(specNOCTLV)
	c.tbs = nil
	c.Subject = DN{{Tag: 0x7f, String: "x"}}
	if _, err := c.TBS(); !errors.Is(err, ErrInvalid) {
		t.Errorf("DN tag 0x7f: %v", err)
	}
	if AttestationKind(9).String() != "unknown" {
		t.Error("kind 9")
	}
}

// Non-minimal TLV widths decode in general (spec A) but not in a certificate: each certificate
// has exactly one TLV form, so its bytes can identify it.
func TestNonMinimalTLVRejected(t *testing.T) {
	// sig-algo 1 as a 2-byte unsigned integer: 24 02 01 becomes 25 02 01 00.
	i := bytes.Index(specNOCTLV, hx("24 02 01 37 03"))
	b := append(append(append([]byte{}, specNOCTLV[:i]...), 0x25, 0x02, 0x01, 0x00), specNOCTLV[i+3:]...)
	if _, err := ParseTLV(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("2-byte sig-algo: %v", err)
	}
	// serial-num length as 2 bytes: 30 01 08 becomes 31 01 08 00.
	b = append([]byte{0x15, 0x31, 0x01, 0x08, 0x00}, specNOCTLV[4:]...)
	if _, err := ParseTLV(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("2-byte serial length: %v", err)
	}
}

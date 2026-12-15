package cert

// Device attestation and Certification Declaration: ports of TestDeviceAttestationCredentials.cpp
// and TestCertificationDeclaration.cpp (connectedhomeip 3e201930b301), the test certificates
// of CHIPAttCert_test_vectors.cpp and credentials/test, and spec 6.2.2, 6.3, F.1, F.2.

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// Spec 6.2.2.3-5: example DAC (preferred and fallback encoding), PAI and PAA (PEM bodies).
var (
	specDAC = hx(`308201e93082018fa00302010202080e063b742bcfbe5d300a06082a8648ce3d04030230463118301606035504030c0f
		4d617474657220546573742050414931143012060a2b0601040182a27c02010c044646463131143012060a2b06010401
		82a27c02020c04383030303020170d3231303632383134323334335a180f39393939313233313233353935395a304b31
		1d301b06035504030c144d6174746572205465737420444143203030303131143012060a2b0601040182a27c02010c04
		4646463131143012060a2b0601040182a27c02020c04383030303059301306072a8648ce3d020106082a8648ce3d0301
		0703420004c2258322c7dc72737c33beed707337aa2485bc46793e4d5ac9a75ad7435266c90a028eecaf2650fe7009ef
		fcaecbead1f2c3d12435dec2ead3d99295bfced6c3a360305e300c0603551d130101ff04023000300e0603551d0f0101
		ff040403020780301d0603551d0e0416041496c2d92494ea9785c0d16708e388f1c091ea0fd5301f0603551d23041830
		168014af42b7094debd515ec6ecf33b81115225f325288300a06082a8648ce3d040302034800304502205fcb29a40d3c
		35a6e8ce6065c6d09da6173dc5b245ec320491e3d34932b73e17022100b456990f520510045a388f754e771540a04497
		923196455e440d6825d9610364`)
	specDACFallback = hx(`308201d030820177a00302010202086de73d970df06690300a06082a8648ce3d04030230463118301606035504030c0f
		4d617474657220546573742050414931143012060a2b0601040182a27c02010c044646463131143012060a2b06010401
		82a27c02020c04383030303020170d3231303632383134323334335a180f39393939313233313233353935395a303331
		31302f06035504030c284d61747465722054657374204441432030303031204d7669643a46464631204d7069643a3830
		30303059301306072a8648ce3d020106082a8648ce3d03010703420004c2258322c7dc72737c33beed707337aa2485bc
		46793e4d5ac9a75ad7435266c90a028eecaf2650fe7009effcaecbead1f2c3d12435dec2ead3d99295bfced6c3a36030
		5e300c0603551d130101ff04023000300e0603551d0f0101ff040403020780301d0603551d0e0416041496c2d92494ea
		9785c0d16708e388f1c091ea0fd5301f0603551d23041830168014af42b7094debd515ec6ecf33b81115225f32528830
		0a06082a8648ce3d040302034700304402206ef62c1da1914e0d49ccf4c1e93a9f5453c0045f0b0989043f502f57b021
		c8be0220008a5b703a622c6ab6a29f930bafc3cd66315ca6a9a7d4f24c79935734cea6de`)
	specPAI = hx(`308201d43082017aa00302010202083e6ce6509ad840cd300a06082a8648ce3d04030230303118301606035504030c0f
		4d617474657220546573742050414131143012060a2b0601040182a27c02010c04464646313020170d32313036323831
		34323334335a180f39393939313233313233353935395a30463118301606035504030c0f4d6174746572205465737420
		50414931143012060a2b0601040182a27c02010c044646463131143012060a2b0601040182a27c02020c043830303030
		59301306072a8648ce3d020106082a8648ce3d0301070342000480ddf11b228f3e31f63bcf5798da14623aebbde82ef3
		78eeadbfb18fe1abce31d08ed4b20604b6ccc6d9b5fab64e7de10cb74be017c9ec1516056d70f2cd0b22a36630643012
		0603551d130101ff040830060101ff020100300e0603551d0f0101ff040403020106301d0603551d0e04160414af42b7
		094debd515ec6ecf33b81115225f325288301f0603551d230418301680146afd22771f511fecbf1641976710dcdc31a1
		717e300a06082a8648ce3d040302034800304502210096c9c8cf2e01886005d8f5bc72c07b75fd9a57695ac491113113
		8bea033ce50302202554943be57d53d6c475f7d23ebfcfc2036cd29ba6393ec7efad8714ab718219`)
	specPAA = hx(`308201bd30820164a00302010202084ea8e83182d41c1c300a06082a8648ce3d04030230303118301606035504030c0f
		4d617474657220546573742050414131143012060a2b0601040182a27c02010c04464646313020170d32313036323831
		34323334335a180f39393939313233313233353935395a30303118301606035504030c0f4d6174746572205465737420
		50414131143012060a2b0601040182a27c02010c04464646313059301306072a8648ce3d020106082a8648ce3d030107
		03420004b6cb6372887f2928f5bac81aa9d93ae2431cada9d79e242f65177ef9ced932a28ecd03baaf6a8fca184a1a50
		3542960d453f303f1f19421d751e8f8f1a9a9b75a366306430120603551d130101ff040830060101ff020101300e0603
		551d0f0101ff040403020106301d0603551d0e041604146afd22771f511fecbf1641976710dcdc31a1717e301f060355
		1d230418301680146afd22771f511fecbf1641976710dcdc31a1717e300a06082a8648ce3d0403020347003044022050
		aa8002f4d932a9a00538f65368ad0fffc8efbbc9beb7da569835cf9aa7510e022023bac8fe0f23e75445b65339081a47
		994929c72aaf0a1548d40d034d514b25de`)
	// Spec F.1: the two example cd_content and CMS SignedData.
	specF1Content1 = hx(`152400012501f1ff360205008018250334122c04135a494732303134315a423333303030312d32342405002406002507
		942624080018`)
	specF1CMS1 = hx(`3081e806092a864886f70d010702a081da3081d7020103310d300b0609608648016503040201304506092a864886f70d
		010701a0380436152400012501f1ff360205008018250334122c04135a494732303134315a423333303030312d323424
		05002406002507942624080018317c307a020103801462fa823359acfaa9963e1cfa140addf504f37160300b06096086
		48016503040201300a06082a8648ce3d04030204463044022043a63f2b943df33c38b3e02fcaa75fe3532aebbf5e63f5
		bbdbc0b1f01d3c4f6002204c1abf5f1807b81894b1576c47e4724e4d966c612ed3fa25c118c3f2b3f90369`)
	specF1Content2 = hx(`152400012501f2ff360205018005028018250334122c04135a494732303134325a423333303030322d32342405002406
		00250794262408002509f1ff250a0080360b1014785ce705b86b8f4e6fc793aa60cb43ea696882d51818`)
	specF1CMS2 = hx(`3082010d06092a864886f70d010702a081ff3081fc020103310d300b0609608648016503040201306906092a864886f7
		0d010701a05c045a152400012501f2ff360205018005028018250334122c04135a494732303134325a42333330303032
		2d3234240500240600250794262408002509f1ff250a0080360b1014785ce705b86b8f4e6fc793aa60cb43ea696882d5
		1818317d307b020103801462fa823359acfaa9963e1cfa140addf504f37160300b0609608648016503040201300a0608
		2a8648ce3d0403020447304502204ae9c9b7f8aa68610add84e41291fc8f4dc533fca29dc1fff2253c09cd32f7750221
		009c0a5fdef9e008d1cc8bb7c3959cdb65c46125cb7295081e47b5c131e4d1f48c`)
	// Spec F.2: attestation_elements_message and attestation signature.
	specF2Elements = hx(`15310111013082010d06092a864886f70d010702a081ff3081fc020103310d300b060960864801650304020130690609
		2a864886f70d010701a05c045a152400012501f2ff360205018005028018250334122c04135a494732303134325a4233
		33303030322d3234240500240600250794262408002509f1ff250a0080360b1014785ce705b86b8f4e6fc793aa60cb43
		ea696882d51818317d307b020103801462fa823359acfaa9963e1cfa140addf504f37160300b06096086480165030402
		01300a06082a8648ce3d0403020447304502204ae9c9b7f8aa68610add84e41291fc8f4dc533fca29dc1fff2253c09cd
		32f7750221009c0a5fdef9e008d1cc8bb7c3959cdb65c46125cb7295081e47b5c131e4d1f48c300220e0421b91c6fdcd
		b40e2a4d2cf31db2b4e18b411b1d3ad4d12a9d90aa8e52fae22603fdc65b28d0f1ff3e0001001773616d706c655f7665
		6e646f725f726573657276656431d0f1ff3e0003001876656e646f725f7265736572766564335f6578616d706c6518`)
	specF2Signature = hx(`7982535d24cfe14a71ab0424cf0bacf1e345487ed50f1ac0bc259eccfb39081ed7a752188d9f76f9063703eb240f9cd1
		4b0a43e741fe60ef2a81635aea5b484d`)
)

func readChipFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(chipDir + path)
	if err != nil {
		t.Fatal(err)
	}
	if blk, _ := pem.Decode(b); blk != nil {
		return blk.Bytes
	}
	return b
}

// testPAAs is GetTestAttestationTrustStore: the two test PAAs.
func testPAAs(t *testing.T) PAAStore {
	t.Helper()
	s := PAAStore{}
	for _, f := range []string{"Chip-Test-PAA-FFF1-Cert.der", "Chip-Test-PAA-NoVID-Cert.der"} {
		if err := s.Add(readChipFile(t, "credentials/paa-root-certs/"+f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	return s
}

// testCDKeys holds the test CD signing key (Chip-Test-CD-Signing-Cert, also spec F.1's sample).
func testCDKeys(t *testing.T) CDKeys {
	t.Helper()
	signer, err := ParseAttestationCert(readChipFile(t, "credentials/certification-declaration/Chip-Test-CD-Signing-Cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	k := CDKeys{}
	if err := k.Add(signer.X509.SubjectKeyId, signer.PublicKey); err != nil {
		t.Fatal(err)
	}
	return k
}

// TestDACVerifierExample_AttestationInfoVerification, TestDeviceAttestationCredentials.cpp:682.
func TestCHIPAttestationInfoVerification(t *testing.T) {
	const test = 682
	info := AttestationInfo{
		Elements:  vecAfter(t, "attestationElementsTestVector", test),
		Challenge: vecAfter(t, "attestationChallengeTestVector", test),
		Signature: vecAfter(t, "attestationSignatureTestVector", test),
		PAI:       vec(t, "sTestCert_PAI_FFF1_8000_Cert").data,
		DAC:       vec(t, "sTestCert_DAC_FFF1_8000_0004_Cert").data,
		Nonce:     vecAfter(t, "attestationNonceTestVector", test),
		VendorID:  0xFFF1, ProductID: 0x8000,
	}
	att, err := VerifyAttestation(info, testPAAs(t), testCDKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	if att.CD.VendorID != 0xFFF1 || att.Chain.DAC.ProductID != 0x8000 || att.Elements.Timestamp != 677103357 {
		t.Errorf("%+v %+v", att.CD, att.Elements)
	}
	for name, mutate := range map[string]func(i *AttestationInfo){
		"signature":   func(i *AttestationInfo) { i.Signature = bytes.Clone(i.Signature); i.Signature[0] ^= 1 },
		"challenge":   func(i *AttestationInfo) { i.Challenge = make([]byte, 16) },
		"nonce":       func(i *AttestationInfo) { i.Nonce = make([]byte, 32) },
		"vendor":      func(i *AttestationInfo) { i.VendorID = 0xFFF2 },
		"product":     func(i *AttestationInfo) { i.ProductID = 0x8001 },
		"DAC for PAI": func(i *AttestationInfo) { i.PAI = i.DAC },
		"other DAC":   func(i *AttestationInfo) { i.DAC = vec(t, "sTestCert_DAC_FFF1_8000_0001_Cert").data },
	} {
		bad := info
		mutate(&bad)
		if _, err := VerifyAttestation(bad, testPAAs(t), testCDKeys(t)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyAttestation(info, PAAStore{}, testCDKeys(t)); !errors.Is(err, ErrCANotFound) {
		t.Errorf("empty PAA store: %v", err)
	}
	if _, err := VerifyAttestation(info, testPAAs(t), CDKeys{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown CD signer: %v", err)
	}
}

// TestDACVerifierExample_CertDeclarationVerification, TestDeviceAttestationCredentials.cpp:757.
func TestCHIPCertDeclarationVerification(t *testing.T) {
	const test = 757
	cd, err := VerifyCD(vecAfter(t, "sTest_CD", test), testCDKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	if enc, err := cd.Encode(); err != nil || !bytes.Equal(enc, vecAfter(t, "sTestCMS_CDContent", test)) {
		t.Fatalf("content: %v", err)
	}
	d := DeviceInfo{VendorID: 0xFFF1, ProductID: 0x8000, DACVendorID: 0xFFF1, DACProductID: 0x8000,
		PAIVendorID: 0xFFF1, PAIProductID: 0x8000, PAIHasProductID: true}
	if err := CheckCD(cd, d); err != nil {
		t.Fatal(err)
	}
}

// TestAttestationTrustStore, TestDeviceAttestationCredentials.cpp:895 (the buffer-size case has
// no counterpart).
func TestCHIPAttestationTrustStore(t *testing.T) {
	s := testPAAs(t)
	fff1 := vec(t, "sTestCert_PAA_FFF1_SKID").data
	for _, tc := range []struct {
		skid []byte
		want error
		file string
	}{
		{fff1, nil, "Chip-Test-PAA-FFF1-Cert.der"},
		{vec(t, "sTestCert_PAA_NoVID_SKID").data, nil, "Chip-Test-PAA-NoVID-Cert.der"},
		{fff1[:19], ErrInvalid, ""},
		{nil, ErrInvalid, ""},
		{hx("6AFD22771F51711FECBF1641976710DCDC31A171"), ErrCANotFound, ""},
	} {
		paa, err := s.Lookup(tc.skid)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%x: %v, want %v", tc.skid, err, tc.want)
			continue
		}
		if tc.file != "" && !bytes.Equal(paa.X509.Raw, readChipFile(t, "credentials/paa-root-certs/"+tc.file)) {
			t.Errorf("%x: wrong PAA", tc.skid)
		}
	}
}

func attCert(t *testing.T, name string) *AttestationCert {
	t.Helper()
	var der []byte
	switch name {
	case "PAA_FFF1", "PAA_NoVID":
		der = readChipFile(t, "credentials/paa-root-certs/Chip-Test-"+strings.Replace(name, "_", "-", 1)+"-Cert.der")
	case "Root01", "Node01_02":
		der = chipDER(t, name)
	default:
		der = vec(t, "sTestCert_"+name+"_Cert").data
	}
	c, err := ParseAttestationCert(der)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

// TestX509_CertChainValidation, TestChipCryptoPAL.cpp:2774 (empty-argument cases have no
// counterpart: the Go API takes parsed certificates).
func TestCHIPCertChainValidation(t *testing.T) {
	for _, tc := range []struct {
		root, ica, leaf string
		ok              bool
	}{
		{"PAA_FFF1", "PAI_FFF1_8000", "DAC_FFF1_8000_0000", true},
		{"PAA_NoVID", "PAI_FFF2_NoPID", "DAC_FFF2_8002_0017", true},
		{"PAA_NoVID", "PAI_FFF2_NoPID_FB", "DAC_FFF2_8003_0018_FB", true},
		{"PAA_NoVID", "PAI_FFF2_8004_FB", "DAC_FFF2_8004_001C_FB", true},
		{"PAA_NoVID", "PAI_FFF2_8004_FB", "DAC_FFF2_8004_0020_ValInPast", true},
		{"PAA_NoVID", "PAI_FFF2_8004_FB", "DAC_FFF2_8004_0021_ValInFuture", true},
		{"PAA_NoVID", "PAI_FFF2_8005_ValInPast", "DAC_FFF2_8005_0022_ValInPast", true},
		{"PAA_NoVID", "PAI_FFF2_8005_ValInFuture", "DAC_FFF2_8005_0023_ValInFuture", true},
		{"PAA_FFF2_ValInPast", "PAI_FFF2_8006_ValInPast", "DAC_FFF2_8006_0024_ValInPast", true},
		{"PAA_FFF2_ValInFuture", "PAI_FFF2_8006_ValInFuture", "DAC_FFF2_8006_0025_ValInFuture", true},
		{"Root01", "", "Node01_02", true},
		{"PAA_FFF1", "", "DAC_FFF1_8000_0000", false},
		{"PAA_FFF1", "PAI_FFF2_NoPID", "DAC_FFF1_8000_0000", false},
		{"PAA_NoVID", "PAI_FFF1_8000", "DAC_FFF1_8000_0000", false},
		{"PAA_NoVID", "PAA_FFF1", "DAC_FFF1_8000_0000", false},
		{"PAA_NoVID", "PAI_FFF2_8004_FB", "DAC_FFF2_8004_0030_Val1SecBefore", false},
		{"PAA_NoVID", "PAI_FFF2_8005_Val1SecBefore", "DAC_FFF2_8005_0032_Val1SecBefore", false},
		{"PAA_NoVID", "PAI_FFF2_8005_ValInFuture", "DAC_FFF2_8005_0033_Val1SecBefore", false},
		{"PAA_FFF2_ValInPast", "PAI_FFF2_8006_ValInPast", "DAC_FFF2_8006_0034_ValInFuture", false},
		{"PAA_FFF2_ValInFuture", "PAI_FFF2_8006_ValInFuture", "DAC_FFF2_8006_0035_Val1SecBefore", false},
	} {
		var ica *AttestationCert
		if tc.ica != "" {
			ica = attCert(t, tc.ica)
		}
		if err := VerifyPath(attCert(t, tc.root), ica, attCert(t, tc.leaf)); (err == nil) != tc.ok {
			t.Errorf("%s / %s / %s: %v", tc.root, tc.ica, tc.leaf, err)
		}
	}
}

// TestX509_IssuingTimestampValidation, TestChipCryptoPAL.cpp:2958.
func TestCHIPIssuingTimestampValidation(t *testing.T) {
	for _, tc := range []struct {
		ref, c string
		ok     bool
	}{
		{"DAC_FFF1_8000_0000", "PAA_FFF1", true},
		{"DAC_FFF1_8000_0000", "PAI_FFF1_8000", true},
		{"DAC_FFF2_8004_0020_ValInPast", "PAA_NoVID", true},
		{"DAC_FFF2_8004_0021_ValInFuture", "PAI_FFF2_8004_FB", true},
		{"DAC_FFF2_8005_0023_ValInFuture", "PAI_FFF2_8005_ValInFuture", true},
		{"DAC_FFF2_8006_0025_ValInFuture", "PAA_FFF2_ValInFuture", true},
		{"DAC_FFF2_8005_0032_Val1SecBefore", "PAI_FFF2_8005_Val1SecBefore", true},
		{"DAC_FFF2_8004_0030_Val1SecBefore", "PAI_FFF2_8004_FB", false},
		{"DAC_FFF2_8005_0032_Val1SecBefore", "PAA_NoVID", false},
		{"PAI_FFF2_8004_FB", "DAC_FFF2_8004_0021_ValInFuture", false},
		{"DAC_FFF2_8006_0034_ValInFuture", "PAI_FFF2_8006_ValInPast", false},
	} {
		if err := ValidAtIssuance(attCert(t, tc.ref), attCert(t, tc.c)); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrExpired)) {
			t.Errorf("%s / %s: %v", tc.ref, tc.c, err)
		}
	}
}

// TestX509_VerifyAttestationCertificateFormat, TestChipCryptoPAL.cpp:2724, with the arrays of
// DacValidationExplicitVectors.h.
func TestCHIPVerifyAttestationCertificateFormat(t *testing.T) {
	paa := readChipFile(t, "credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.der")
	for _, tc := range []struct {
		name string
		der  []byte
		kind AttestationKind
		ok   bool
	}{
		{"PAA_FFF1", paa, KindPAA, true},
		{"PAI_FFF1_8000", vec(t, "sTestCert_PAI_FFF1_8000_Cert").data, KindPAI, true},
		{"DAC_FFF2_8002_0017", vec(t, "sTestCert_DAC_FFF2_8002_0017_Cert").data, KindDAC, true},
		{"empty", nil, KindDAC, false},
		{"PAI_FFF2_NoPID_FB as DAC", vec(t, "sTestCert_PAI_FFF2_NoPID_FB_Cert").data, KindDAC, false},
		{"DAC_FFF2_8006_0025 as PAA", vec(t, "sTestCert_DAC_FFF2_8006_0025_ValInFuture_Cert").data, KindPAA, false},
		{"kPaaWithNoPathlen", vec(t, "kPaaWithNoPathlen").data, KindPAA, true},
		{"kPaiPathLenMissing", vec(t, "kPaiPathLenMissing").data, KindPAI, false},
		{"kPaiPathLen1", vec(t, "kPaiPathLen1").data, KindPAI, false},
		{"kPaaPathLen2", vec(t, "kPaaPathLen2").data, KindPAA, false},
		{"kWrongPathLenFormat", vec(t, "kWrongPathLenFormat").data, KindPAI, false},
		{"kDacMalformedSkid", vec(t, "kDacMalformedSkid").data, KindDAC, false},
		{"kDacMalformedAkid", vec(t, "kDacMalformedAkid").data, KindDAC, false},
		{"kPaiMalformedSkid", vec(t, "kPaiMalformedSkid").data, KindPAI, false},
		{"kPaiMalformedAkid", vec(t, "kPaiMalformedAkid").data, KindPAI, false},
	} {
		if _, err := CheckAttestationFormat(tc.der, tc.kind); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// Every DAC of CHIPAttCert_test_vectors.cpp has a PAI there whose chain to the test PAAs
// verifies, except the two-CDP DAC, which repeats an extension (RFC 5280 4.2 forbids it).
func TestCHIPAttestationChains(t *testing.T) {
	store := testPAAs(t)
	for _, n := range []string{"PAA_FFF2_ValInPast", "PAA_FFF2_ValInFuture"} {
		store[string(attCert(t, n).X509.SubjectKeyId)] = attCert(t, n)
	}
	var pais [][]byte
	for name := range loadChip(t) {
		if strings.HasPrefix(name, "sTestCert_PAI_") && strings.HasSuffix(name, "_Cert") {
			pais = append(pais, vec(t, name).data)
		}
	}
	n := 0
	for name := range loadChip(t) {
		if !strings.HasPrefix(name, "sTestCert_DAC_") || !strings.HasSuffix(name, "_Cert") || strings.Contains(name, "_Issuer_") ||
			strings.Contains(name, "CRLIssuers") {
			continue
		}
		err := ErrCANotFound
		for _, pai := range pais {
			if _, err = VerifyAttestationChain(vec(t, name).data, pai, store); err == nil {
				break
			}
		}
		wantFail := strings.Contains(name, "Val1SecBefore") || strings.Contains(name, "8006_0034") || strings.Contains(name, "2CDPs")
		if (err != nil) != wantFail {
			t.Errorf("%s: %v", name, err)
		}
		n++
	}
	if n != 50 {
		t.Errorf("%d DACs, want 50", n)
	}
}

// Spec 6.2.2.3-5: the example chain verifies, with the DAC in both encodings.
func TestSpecAttestationExamples(t *testing.T) {
	store := PAAStore{}
	if err := store.Add(specPAA); err != nil {
		t.Fatal(err)
	}
	for _, dac := range [][]byte{specDAC, specDACFallback} {
		ch, err := VerifyAttestationChain(dac, specPAI, store)
		if err != nil {
			t.Fatal(err)
		}
		if ch.DAC.VendorID != 0xFFF1 || ch.DAC.ProductID != 0x8000 || ch.PAI.ProductID != 0x8000 || ch.PAA.VendorID != 0xFFF1 {
			t.Errorf("IDs %+v", ch.DAC)
		}
	}
	if _, err := VerifyAttestationChain(specPAI, specPAI, store); err == nil {
		t.Error("PAI accepted as DAC")
	}
	if _, err := VerifyAttestationChain(specDAC, specDAC, store); err == nil {
		t.Error("DAC accepted as PAI")
	}
	if err := (PAAStore{}).Add(specPAI); err == nil {
		t.Error("PAI accepted as PAA")
	}
}

// Spec 6.2.2.2: the fallback method examples (CN = Matter Test DAC ... with Mvid:/Mpid:).
func TestSpecVIDPIDFallback(t *testing.T) {
	for _, tc := range []struct {
		cn       string
		vid, pid uint16
		ok       bool
	}{
		{"ACME Matter Devel DAC 5CDA9899 Mvid:FFF1 Mpid:00B1", 0xFFF1, 0x00B1, true},
		{"ACME Matter Devel DAC 5CDA9899 Mpid:00B1 Mvid:FFF1", 0xFFF1, 0x00B1, true},
		{"Mpid:00B1,ACME Matter Devel DAC 5CDA9899,Mvid:FFF1", 0xFFF1, 0x00B1, true},
		{"ACME Matter Devel DAC 5CDA9899 Mvid:FFF1Mpid:00B1", 0xFFF1, 0x00B1, true},
		{"Mvid:FFF1ACME Matter Devel DAC 5CDAMpid:00B19899", 0xFFF1, 0x00B1, true},
		{"ACME Matter Devel DAC 5CDA9899 Mvid:FF1 Mpid:00B1", 0, 0, false},
		{"ACME Matter Devel DAC 5CDA9899 Mvid:fff1 Mpid:00B1", 0, 0, false},
		{"ACME Matter Devel DAC 5CDA9899 Mvid:FFF1 Mpid:B1", 0, 0, false},
		{"ACME Matter Devel DAC 5CDA9899 Mpid: Mvid:FFF1", 0, 0, false},
		{"Mpid:Mvid:FFF1 Mpid:12cd Matter Test Mpid:FE67", 0xFFF1, 0xFE67, true},
	} {
		vid, okV, errV := fallbackID(tc.cn, "Mvid:")
		pid, okP, errP := fallbackID(tc.cn, "Mpid:")
		ok := errV == nil && errP == nil && okV && okP
		if ok != tc.ok || (ok && (vid != tc.vid || pid != tc.pid)) {
			t.Errorf("%q: %04X %04X %v %v", tc.cn, vid, pid, errV, errP)
		}
	}
}

// Spec F.1 and the test CDs of credentials/test/certification-declaration.
func TestSpecCertificationDeclarations(t *testing.T) {
	keys := testCDKeys(t)
	for i, tc := range []struct{ cms, content []byte }{{specF1CMS1, specF1Content1}, {specF1CMS2, specF1Content2}} {
		cd, err := VerifyCD(tc.cms, keys)
		if err != nil {
			t.Fatalf("F.1 example %d: %v", i+1, err)
		}
		if enc, _ := cd.Encode(); !bytes.Equal(enc, tc.content) {
			t.Errorf("F.1 example %d: content", i+1)
		}
	}
	cd, _ := VerifyCD(specF1CMS2, keys)
	if !cd.DACOrigin || cd.DACOriginVendorID != 0xFFF1 || cd.DACOriginProductID != 0x8000 ||
		!cd.HasAuthorizedPAA(hx("785ce705b86b8f4e6fc793aa60cb43ea696882d5")) || !cd.HasProductID(0x8002) {
		t.Errorf("F.1 example 2: %+v", cd)
	}
	entries, err := os.ReadDir(chipDir + "credentials/certification-declaration")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".der") {
			continue
		}
		cd, err := VerifyCD(readChipFile(t, "credentials/certification-declaration/"+name), keys)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		parts := strings.Split(strings.TrimSuffix(name, ".der"), "-")
		if got := strings.ToUpper(hexU16(cd.VendorID)); got != parts[3] || !strings.Contains(name, hexU16(cd.ProductIDs[0])) ||
			cd.DACOrigin != strings.HasSuffix(name, "WithDACOrigin.der") {
			t.Errorf("%s: %+v", name, cd)
		}
		n++
	}
	if n != 10 {
		t.Errorf("%d test CDs", n)
	}
}

func hexU16(v uint16) string { return strings.ToUpper(string(hexDigits(uint64(v), 4))) }

func hexDigits(v uint64, n int) []byte {
	const digits = "0123456789ABCDEF"
	b := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		b[i] = digits[v&0xf]
		v >>= 4
	}
	return b
}

// Spec F.2: the attestation elements decode, the signature verifies with the example key, the
// embedded CD verifies; encoding without the vendor fields keeps the standard ones.
func TestSpecAttestationElements(t *testing.T) {
	e, err := DecodeAttestationElements(specF2Elements)
	if err != nil {
		t.Fatal(err)
	}
	if e.Timestamp != 677103357 || !bytes.Equal(e.AttestationNonce, hx("e0421b91c6fdcdb40e2a4d2cf31db2b4e18b411b1d3ad4d12a9d90aa8e52fae2")) ||
		e.FirmwareInformation != nil {
		t.Errorf("%+v", e)
	}
	if !mcrypto.Verify(specDACPub, TBS(specF2Elements, specChallenge), specF2Signature) {
		t.Error("F.2 signature")
	}
	if _, err := VerifyCD(e.CertificationDeclaration, testCDKeys(t)); err != nil {
		t.Error(err)
	}
	enc, err := e.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := DecodeAttestationElements(enc); err != nil || again.Timestamp != e.Timestamp ||
		!bytes.Equal(again.CertificationDeclaration, e.CertificationDeclaration) {
		t.Errorf("re-encode: %v", err)
	}
	if !bytes.HasPrefix(specF2Elements, enc[:len(enc)-1]) {
		t.Error("standard fields not encoded as in F.2")
	}
}

// CertificationElements of sTestCMS_CertElements01/02, TestCertificationDeclaration.cpp:94, 131.
var chipCDElements = []CertificationElements{
	{FormatVersion: 1, VendorID: 0xFFF1, ProductIDs: []uint16{0x8000}, DeviceTypeID: 0x1234,
		CertificateID: "ZIG20141ZB330001-24", VersionNumber: 0x2694},
	{FormatVersion: 1, VendorID: 0xFFF2, ProductIDs: []uint16{0x8001, 0x8002}, DeviceTypeID: 0x1234,
		CertificateID: "ZIG20142ZB330002-24", VersionNumber: 0x2694, DACOrigin: true, DACOriginVendorID: 0xFFF1, DACOriginProductID: 0x8000},
}

func equalElements(a, b *CertificationElements) bool {
	if a.FormatVersion != b.FormatVersion || a.VendorID != b.VendorID || a.DeviceTypeID != b.DeviceTypeID ||
		a.CertificateID != b.CertificateID || a.SecurityLevel != b.SecurityLevel || a.SecurityInformation != b.SecurityInformation ||
		a.VersionNumber != b.VersionNumber || a.CertificationType != b.CertificationType || a.DACOrigin != b.DACOrigin ||
		(a.DACOrigin && (a.DACOriginVendorID != b.DACOriginVendorID || a.DACOriginProductID != b.DACOriginProductID)) ||
		len(a.ProductIDs) != len(b.ProductIDs) || len(a.AuthorizedPAAs) != len(b.AuthorizedPAAs) {
		return false
	}
	for i := range a.ProductIDs {
		if a.ProductIDs[i] != b.ProductIDs[i] {
			return false
		}
	}
	for i := range a.AuthorizedPAAs {
		if !bytes.Equal(a.AuthorizedPAAs[i], b.AuthorizedPAAs[i]) {
			return false
		}
	}
	return true
}

// TestCD_EncodeDecode (:317) and TestCD_CertificationElementsDecoder (:453).
func TestCHIPCDEncodeDecode(t *testing.T) {
	for i, content := range [][]byte{vec(t, "sTestCMS_CDContent01").data, vec(t, "sTestCMS_CDContent02").data} {
		e := &chipCDElements[i]
		enc, err := e.Encode()
		if err != nil || !bytes.Equal(enc, content) {
			t.Fatalf("case %d encode: %v", i, err)
		}
		dec, err := DecodeCertificationElements(enc)
		if err != nil || !equalElements(dec, e) {
			t.Fatalf("case %d decode: %+v %v", i, dec, err)
		}
		for _, p := range e.ProductIDs {
			if !dec.HasProductID(p) || dec.HasProductID(0x9000) {
				t.Errorf("case %d: product IDs", i)
			}
		}
	}
}

// TestCD_EncodeDecode_Errors, TestCertificationDeclaration.cpp:358.
func TestCHIPCDEncodeDecodeErrors(t *testing.T) {
	for _, n := range []string{"sTestCMS_CDContent01_Err01", "sTestCMS_CDContent01_Err02"} {
		if _, err := DecodeCertificationElements(vec(t, n).data); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

// TestCD_CMSSignAndVerify, TestCertificationDeclaration.cpp:392.
func TestCHIPCDCMSSignAndVerify(t *testing.T) {
	signer, err := ParseAttestationCert(vec(t, "sTestCMS_SignerCert").data)
	if err != nil {
		t.Fatal(err)
	}
	kid := signer.X509.SubjectKeyId
	known, err := mcrypto.NewPrivateKey(vec(t, "sTestCMS_SignerSerializedKeypair").data[65:])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key     *mcrypto.PrivateKey
		content []byte
	}{{newKey(t), vec(t, "sTestCMS_CDContent01").data}, {known, vec(t, "sTestCMS_CDContent02").data}} {
		cms, err := SignCD(tc.content, kid, tc.key)
		if err != nil {
			t.Fatal(err)
		}
		cd, err := ParseCD(cms)
		if err != nil || cd.Verify(tc.key.PublicKey()) != nil || !bytes.Equal(cd.Content, tc.content) || !bytes.Equal(cd.KeyID, kid) {
			t.Fatalf("%v", err)
		}
	}
	if !bytes.Equal(known.PublicKey(), signer.PublicKey) {
		t.Error("serialized keypair does not match the signer certificate")
	}
}

// TestCD_CMSVerifyAndExtract, TestCertificationDeclaration.cpp:423; the signed messages are
// spec F.1's.
func TestCHIPCDCMSVerifyAndExtract(t *testing.T) {
	signer, err := ParseAttestationCert(vec(t, "sTestCMS_SignerCert").data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.PublicKey, vec(t, "sTestCMS_SignerPublicKey").data) {
		t.Fatal("signer key")
	}
	for i, n := range []string{"01", "02"} {
		cms := vec(t, "sTestCMS_SignedMessage"+n).data
		if i == 0 && !bytes.Equal(cms, specF1CMS1) {
			t.Errorf("sTestCMS_SignedMessage%s differs from spec F.1", n)
		}
		cd, err := ParseCD(cms)
		if err != nil || cd.Verify(signer.PublicKey) != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if !bytes.Equal(cd.Content, vec(t, "sTestCMS_CDContent"+n).data) || !bytes.Equal(cd.KeyID, signer.X509.SubjectKeyId) {
			t.Errorf("%s: content or key ID", n)
		}
		bad := bytes.Clone(cms)
		bad[len(bad)-1] ^= 1
		if cd, err := ParseCD(bad); err == nil && cd.Verify(signer.PublicKey) == nil {
			t.Errorf("%s: corrupted signature verified", n)
		}
	}
}

// TestCD_EncodeDecode_Random, TestCertificationDeclaration.cpp:499.
func TestCHIPCDEncodeDecodeRandom(t *testing.T) {
	e := CertificationElements{FormatVersion: 0x6F, VendorID: 0x88EA, DeviceTypeID: 0x1234, CertificateID: "ZIG20141ZB330001-24",
		SecurityLevel: 10, SecurityInformation: 0xFA, VersionNumber: 0x28CA, CertificationType: 1,
		DACOriginVendorID: 0x01DC, DACOriginProductID: 0x10EE}
	for i := 0; i < MaxCDProductIDs; i++ {
		e.ProductIDs = append(e.ProductIDs, uint16(0x8000+i))
	}
	kid := hx("F444CABBC5016577AA8B44FFB90FCCA140FE6620")
	for j := 0; j < MaxCDAuthorizedPAAs; j++ {
		kid[j%KeyIDSize] ^= 0xFF
		e.AuthorizedPAAs = append(e.AuthorizedPAAs, bytes.Clone(kid))
	}
	enc, err := e.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeCertificationElements(enc)
	if err != nil {
		t.Fatal(err)
	}
	e.DACOriginVendorID, e.DACOriginProductID = 0, 0 // not present: DACOrigin is false
	if !equalElements(dec, &e) || dec.HasProductID(uint16(0x8000+MaxCDProductIDs)) {
		t.Fatalf("%+v", dec)
	}
	for j := 0; j < MaxCDAuthorizedPAAs; j++ {
		if !dec.HasAuthorizedPAA(e.AuthorizedPAAs[j]) {
			t.Errorf("PAA %d", j)
		}
		kid[(KeyIDSize-1-j)%KeyIDSize] ^= 0x5A
		if dec.HasAuthorizedPAA(kid) {
			t.Errorf("unknown PAA %d found", j)
		}
	}
	e.ProductIDs = append(e.ProductIDs, 1)
	if _, err := e.Encode(); err == nil {
		t.Error("101 product IDs encoded")
	}
}

// TestCD_DefaultCdTrustStore, TestCertificationDeclaration.cpp:596 (the slot and certificate
// chain behaviour of CsaCdKeysTrustStore has no counterpart: CDKeys is a plain map).
func TestCHIPCDDefaultTrustStore(t *testing.T) {
	keys := testCDKeys(t)
	untrusted := vec(t, "gUntrustedCd").data
	if _, err := VerifyCD(untrusted, keys); !errors.Is(err, ErrNotFound) {
		t.Fatalf("untrusted CD: %v", err)
	}
	if _, err := VerifyCD(vec(t, "sTestCMS_SignedMessage01").data, keys); err != nil {
		t.Fatal(err)
	}
	cd, err := ParseCD(untrusted)
	if err != nil || !bytes.Equal(cd.KeyID, vec(t, "gUntrustedCdKid").data) {
		t.Fatalf("%v", err)
	}
	if err := keys.Add(vec(t, "gUntrustedCdKid").data, vec(t, "gUntrustedCdVerifyingKeyBytes").data); err != nil {
		t.Fatal(err)
	}
	if e, err := VerifyCD(untrusted, keys); err != nil || len(e.ProductIDs) != 32 {
		t.Fatalf("%v", err)
	}
}

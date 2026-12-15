package cert

// Ports of connectedhomeip src/credentials/tests/TestChipCert.cpp (commit 3e201930b301),
// named TestCHIP<test>. The vectors come from the vendored CHIPCert_*_test_vectors.cpp.

import (
	"bytes"
	"errors"
	"testing"
)

// gTestCerts, CHIPCert_test_vectors.cpp:36 (PDCID01 is checked separately).
var chipTestCerts = []string{
	"Root01", "Root02", "Root03", "ICA01", "ICA02", "ICA01_1", "FWSign01", "Node01_01", "Node01_02",
	"Node02_01", "Node02_02", "Node02_03", "Node02_04", "Node02_05", "Node02_06", "Node02_07", "Node02_08", "PDCID01",
}

func chipTLV(t *testing.T, name string) []byte { return vec(t, "sTestCert_"+name+"_Chip").data }
func chipDER(t *testing.T, name string) []byte { return vec(t, "sTestCert_"+name+"_DER").data }

func chipCert(t *testing.T, name string) *Cert {
	t.Helper()
	c, err := ParseTLV(chipTLV(t, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

// TestChipCert_ChipToX509, TestChipCert.cpp:184.
func TestCHIPChipToX509(t *testing.T) {
	for _, n := range chipTestCerts {
		der, err := ConvertTLVToDER(chipTLV(t, n))
		if err != nil || !bytes.Equal(der, chipDER(t, n)) {
			t.Errorf("%s: %v\n got %x\nwant %x", n, err, der, chipDER(t, n))
		}
	}
	if _, err := ConvertTLVToDER(vec(t, "sTestCert_Node01_01_Err01_Chip").data); !errors.Is(err, ErrInvalid) {
		t.Errorf("Err01: %v, want ErrInvalid", err)
	}
}

// isEncodingError is the error kind of CHIP's conversion and load failures.
func isEncodingError(err error) bool {
	return errors.Is(err, ErrInvalid) || errors.Is(err, ErrTooLarge)
}

// TestChipCert_ChipToX509_ErrorCases, TestChipCert.cpp:222.
func TestCHIPChipToX509ErrorCases(t *testing.T) {
	for _, n := range listN(t, "gTestCert_ChipToX509_ErrorCases", 43) {
		if _, err := ConvertTLVToDER(vec(t, n).data); !isEncodingError(err) {
			t.Errorf("%s (%v) converted", n, vec(t, n))
		}
	}
}

// TestChipCert_X509ToChip, TestChipCert.cpp:290.
func TestCHIPX509ToChip(t *testing.T) {
	for _, n := range chipTestCerts {
		b, err := ConvertDERToTLV(chipDER(t, n))
		if err != nil || !bytes.Equal(b, chipTLV(t, n)) {
			t.Errorf("%s: %v\n got %x\nwant %x", n, err, b, chipTLV(t, n))
		}
	}
}

// TestChipCert_X509ToChip_ErrorCases, TestChipCert.cpp:313.
func TestCHIPX509ToChipErrorCases(t *testing.T) {
	for _, n := range listN(t, "gTestCert_X509ToChip_ErrorCases", 50) {
		if _, err := ConvertDERToTLV(vec(t, n).data); !isEncodingError(err) {
			t.Errorf("%s (%v) converted", n, vec(t, n))
		}
	}
}

// TestChipCert_ChipDN, TestChipCert.cpp:327. ChipDN's 5-attribute buffer is the MaxRDNs
// rule here; CATValues serialisation has no counterpart.
func TestCHIPChipDN(t *testing.T) {
	var empty DN
	if typ, err := empty.Type(); err != nil || typ != TypeNotSpecified {
		t.Fatalf("empty DN: %v %v", typ, err)
	}
	dn := DN{
		{Tag: AttrCommonName, String: "Test NOC"},
		{Tag: AttrMatterNodeID, Value: 0xAAAABBBBCCCCDDDD},
		{Tag: AttrMatterFabricID, Value: 0xFAB00000FAB00001},
		{Tag: AttrGivenName | AttrPrintable, String: "John"},
		{Tag: AttrMatterNOCCAT, Value: 0xABCD0001},
	}
	if typ, err := dn.Type(); err != nil || typ != TypeNode {
		t.Fatalf("type %v %v", typ, err)
	}
	if id, err := dn.ID(); err != nil || id != 0xAAAABBBBCCCCDDDD {
		t.Errorf("ID %X %v", id, err)
	}
	if f, err := dn.FabricID(); err != nil || f != 0xFAB00000FAB00001 {
		t.Errorf("fabric %X %v", f, err)
	}
	c := chipCert(t, "Node01_01")
	c.Subject = append(dn, Attr{Tag: AttrGivenName | AttrPrintable, String: "John"})
	if _, err := c.EncodeTLV(); !errors.Is(err, ErrInvalid) {
		t.Errorf("6 RDNs: %v", err)
	}
}

// TestChipCert_CertType, TestChipCert.cpp:1215, and TestChipCert_CertId, :1257.
func TestCHIPCertTypeAndID(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  Type
		id   uint64
	}{
		{"Root01", TypeRoot, 0xCACACACA00000001}, {"Root02", TypeRoot, 0xCACACACA00000002},
		{"ICA01", TypeICA, 0xCACACACA00000003}, {"ICA02", TypeICA, 0xCACACACA00000004},
		{"ICA01_1", TypeICA, 0xCACACACA00000005}, {"FWSign01", TypeFirmwareSigning, 0xFFFFFFFF00000001},
		{"Node01_01", TypeNode, 0xDEDEDEDE00010001}, {"Node01_02", TypeNode, 0xDEDEDEDE00010002},
		{"Node02_01", TypeNode, 0xDEDEDEDE00020001}, {"Node02_02", TypeNode, 0xDEDEDEDE00020002},
		{"PDCID01", TypeNetworkIdentity, 0},
	} {
		c := chipCert(t, tc.name)
		if typ, err := c.Type(); err != nil || typ != tc.typ {
			t.Errorf("%s: type %v %v, want %v", tc.name, typ, err, tc.typ)
		}
		id, err := c.Subject.ID()
		if (tc.id == 0 && !errors.Is(err, ErrWrongDN)) || (tc.id != 0 && (err != nil || id != tc.id)) {
			t.Errorf("%s: ID %X %v, want %X", tc.name, id, err, tc.id)
		}
	}
}

var chipNodeCerts = []struct {
	name, ica, root string
	node            uint64
	compressed      uint64
	cats            []uint32
}{
	{"Node01_01", "ICA01", "Root01", 0xDEDEDEDE00010001, 0x3893C4324526C775, nil},
	{"Node01_02", "", "Root01", 0xDEDEDEDE00010002, 0x3893C4324526C775, nil},
	{"Node02_01", "ICA02", "Root02", 0xDEDEDEDE00020001, 0x89E8911178DAC089, nil},
	{"Node02_02", "ICA02", "Root02", 0xDEDEDEDE00020002, 0x89E8911178DAC089, nil},
	{"Node02_03", "ICA02", "Root02", 0xDEDEDEDE00020003, 0x89E8911178DAC089, []uint32{0xABCD0001}},
	{"Node02_04", "ICA02", "Root02", 0xDEDEDEDE00020004, 0x89E8911178DAC089, []uint32{0xABCE1002, 0xABCD0003}},
	{"Node02_05", "ICA02", "Root02", 0xDEDEDEDE00020005, 0x89E8911178DAC089, []uint32{0xABCD0010, 0xABCE1008}},
	{"Node02_06", "ICA02", "Root02", 0xDEDEDEDE00020006, 0x89E8911178DAC089, nil},
	{"Node02_07", "ICA02", "Root02", 0xDEDEDEDE00020007, 0x89E8911178DAC089, nil},
	{"Node02_08", "ICA02", "Root02", 0xDEDEDEDE00020008, 0x89E8911178DAC089, []uint32{0xABCF00A0, 0xABCD0020, 0xABCE0100}},
}

// TestChipCert_ExtractNodeIdFabricId (:1847), ExtractOperationalDiscoveryId (:1963) and
// ExtractAndValidateCATsFromOpCert (:2019).
func TestCHIPExtractOperationalIDs(t *testing.T) {
	const fabric = 0xFAB000000000001D
	for _, tc := range chipNodeCerts {
		c := chipCert(t, tc.name)
		id, err := c.Subject.ID()
		f, ferr := c.Subject.FabricID()
		if err != nil || ferr != nil || id != tc.node || f != fabric {
			t.Errorf("%s: node %X %v fabric %X %v", tc.name, id, err, f, ferr)
		}
		root := chipCert(t, tc.root)
		if cf, err := CompressedFabricID(root.PublicKey, f); err != nil || cf != tc.compressed {
			t.Errorf("%s: compressed fabric ID %X %v", tc.name, cf, err)
		}
		cats, err := c.Subject.CATs()
		if err != nil || len(cats) != len(tc.cats) {
			t.Errorf("%s: CATs %X %v", tc.name, cats, err)
			continue
		}
		for i := range cats {
			if cats[i] != tc.cats[i] {
				t.Errorf("%s: CATs %X, want %X", tc.name, cats, tc.cats)
			}
		}
	}
	if _, err := chipCert(t, "ICA01").Subject.FabricID(); !errors.Is(err, ErrNotFound) {
		t.Errorf("ICA01 fabric ID: %v", err)
	}
	if _, err := chipCert(t, "Root01").Subject.CATs(); err == nil {
		t.Error("Root01 has CATs")
	}
	if _, err := ParseTLV(vec(t, "sChipTest_NOC_Subject_CAT_Invalid_Cert_CHIP").data); err == nil {
		t.Error("CAT version 0 decoded")
	}
	c, err := ParseTLV(vec(t, "sChipTest_NOC_Subject_CAT_Twice_Cert_CHIP").data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Subject.CATs(); !errors.Is(err, ErrWrongDN) {
		t.Errorf("CAT twice: %v", err)
	}
}

// TestChipCert_ExtractSubjectDNFromChipCert, TestChipCert.cpp:2152, both forms.
func TestCHIPExtractSubjectDN(t *testing.T) {
	for _, tc := range []struct {
		name string
		dn   DN
	}{
		{"Root01", DN{{Tag: AttrMatterRCACID, Value: 0xCACACACA00000001}}},
		{"Root02", DN{{Tag: AttrMatterRCACID, Value: 0xCACACACA00000002}, {Tag: AttrMatterFabricID, Value: 0xFAB000000000001D}}},
		{"ICA02", DN{{Tag: AttrMatterICACID, Value: 0xCACACACA00000004}, {Tag: AttrMatterFabricID, Value: 0xFAB000000000001D}}},
		{"Node01_01", DN{{Tag: AttrMatterNodeID, Value: 0xDEDEDEDE00010001}, {Tag: AttrMatterFabricID, Value: 0xFAB000000000001D}}},
		{"Node02_03", DN{
			{Tag: AttrMatterNodeID, Value: 0xDEDEDEDE00020003}, {Tag: AttrMatterFabricID, Value: 0xFAB000000000001D},
			{Tag: AttrCommonName, String: "TestCert02_03"}, {Tag: AttrMatterNOCCAT, Value: 0xABCD0001},
		}},
		{"PDCID01", nil},
	} {
		fromTLV := chipCert(t, tc.name)
		fromDER, err := ParseDER(chipDER(t, tc.name))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.dn != nil && (!fromTLV.Subject.Equal(tc.dn) || !fromDER.Subject.Equal(tc.dn)) {
			t.Errorf("%s: %v / %v, want %v", tc.name, fromTLV.Subject, fromDER.Subject, tc.dn)
		}
	}
}

// TestChipCert_ExtractPublicKeyAndSKID, TestChipCert.cpp:2231.
func TestCHIPExtractPublicKeyAndSKID(t *testing.T) {
	for _, n := range chipTestCerts {
		if n == "Root03" {
			continue // not in the test's table
		}
		c := chipCert(t, n)
		if !bytes.Equal(c.PublicKey, vec(t, "sTestCert_"+n+"_PublicKey").data) {
			t.Errorf("%s: public key", n)
		}
		if n == "PDCID01" {
			if c.SubjectKeyID() != nil {
				t.Errorf("%s: has an SKID", n)
			}
			continue
		}
		if !bytes.Equal(c.SubjectKeyID(), vec(t, "sTestCert_"+n+"_SubjectKeyId").data) {
			t.Errorf("%s: SKID", n)
		}
	}
}

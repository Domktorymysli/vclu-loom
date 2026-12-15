package cert

// Ports of the certificate generation tests of TestChipCert.cpp (commit 3e201930b301).

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

func newKey(t *testing.T) *mcrypto.PrivateKey {
	t.Helper()
	k, err := mcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// kSubjectAltNameAsFutureExt, TestChipCert.cpp:106.
var subjectAltNameExt = derElem(tagSequence, derElem(tagOID, []byte{0x55, 0x1d, 0x11}), derElem(tagOctetString, []byte("test@example.com")))

func dn(attrs ...Attr) DN { return attrs }

func rcacID(v uint64) Attr   { return Attr{Tag: AttrMatterRCACID, Value: v} }
func icacID(v uint64) Attr   { return Attr{Tag: AttrMatterICACID, Value: v} }
func nodeID(v uint64) Attr   { return Attr{Tag: AttrMatterNodeID, Value: v} }
func fabricID(v uint64) Attr { return Attr{Tag: AttrMatterFabricID, Value: v} }

// roundTrip converts an issued certificate DER to TLV, decodes it and returns it, like the tests'
// ConvertX509CertToChipCert + DecodeChipCert.
func roundTrip(t *testing.T, c *Cert) *Cert {
	t.Helper()
	der, err := c.EncodeDER()
	if err != nil {
		t.Fatal(err)
	}
	b, err := ConvertDERToTLV(der)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseTLV(b)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := back.EncodeDER(); !bytes.Equal(d, der) {
		t.Fatal("DER changed in the round trip")
	}
	return back
}

const genStart, genEnd = 631161876, 729942000 // the tests' ValidityStart and ValidityEnd

// TestChipCert_GenerateRootCert (:1366) and GenerateRootFabCert (:1438).
func TestCHIPGenerateRootCert(t *testing.T) {
	key := newKey(t)
	root := dn(rcacID(0xabcdabcd))
	tmpl := Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd, Subject: root, Issuer: root}
	for _, future := range [][][]byte{nil, {subjectAltNameExt}} {
		tmpl.Future = future
		c, err := NewRCAC(tmpl, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateRCAC(roundTrip(t, c)); err != nil {
			t.Fatal(err)
		}
	}
	tmpl.Future, tmpl.NotAfter = nil, 0
	c, err := NewRCAC(tmpl, key)
	if err != nil || roundTrip(t, c).NotAfter != 0 {
		t.Fatalf("no expiry: %v", err)
	}
	tmpl.NotAfter = genEnd

	bad := tmpl
	bad.Subject, bad.Issuer = dn(icacID(0xabcdabcd)), dn(icacID(0xabcdabcd))
	if _, err := NewRCAC(bad, key); err == nil {
		t.Error("root with an ICAC subject issued")
	}
	bad = tmpl
	bad.Issuer = dn(rcacID(0xffffeeee))
	if _, err := NewRCAC(bad, key); err == nil {
		t.Error("root with a different issuer issued")
	}
	// The serial is unsigned here, so CHIP's "-1" case becomes zero and oversized serials.
	for _, serial := range [][]byte{nil, {0, 0}, bytes.Repeat([]byte{0xff}, 20)} {
		bad = tmpl
		bad.SerialNumber = serial
		if _, err := NewRCAC(bad, key); err == nil {
			t.Errorf("serial %x accepted", serial)
		}
	}

	fab := dn(rcacID(0xabcdabcd), fabricID(0xabcd))
	if c, err := NewRCAC(Template{SerialNumber: []byte{1}, NotBefore: genStart, NotAfter: genEnd, Subject: fab, Issuer: fab}, key); err != nil {
		t.Fatal(err)
	} else if err := ValidateRCAC(roundTrip(t, c)); err != nil {
		t.Fatal(err)
	}
}

// TestChipCert_GenerateICACert, TestChipCert.cpp:1465.
func TestCHIPGenerateICACert(t *testing.T) {
	key, icaKey := newKey(t), newKey(t)
	tmpl := Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(icacID(0xABCDABCDABCDABCD)), Issuer: dn(rcacID(0x43215678FEDCABCD))}
	for _, future := range [][][]byte{nil, {subjectAltNameExt}} {
		tmpl.Future = future
		c, err := NewICAC(tmpl, icaKey.PublicKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateICAC(roundTrip(t, c)); err != nil {
			t.Fatal(err)
		}
	}
	bad := tmpl
	bad.Subject = dn(nodeID(0xABCDABCDABCDABCD), fabricID(0xFAB00000FAB00001))
	if _, err := NewICAC(bad, icaKey.PublicKey(), key); err == nil {
		t.Error("ICAC with a node subject issued")
	}
	bad = tmpl
	bad.SerialNumber = []byte{0}
	if _, err := NewICAC(bad, icaKey.PublicKey(), key); err == nil {
		t.Error("serial number 0 accepted")
	}
}

// TestChipCert_GenerateNOCRoot, TestChipCert.cpp:1517.
func TestCHIPGenerateNOCRoot(t *testing.T) {
	key, nocKey := newKey(t), newKey(t)
	tmpl := Template{SerialNumber: []byte{0x01, 0xe2, 0x40}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(nodeID(0xABCDABCDABCDABCD), fabricID(0xFAB00000FAB00001)), Issuer: dn(rcacID(0x8888999944442222))}
	for _, future := range [][][]byte{nil, {subjectAltNameExt}} {
		tmpl.Future = future
		c, err := NewNOC(tmpl, nocKey.PublicKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateNOC(roundTrip(t, c)); err != nil {
			t.Fatal(err)
		}
	}
	bad := tmpl
	bad.Subject = dn(fabricID(0xFAB00000FAB00001))
	if _, err := NewNOC(bad, nocKey.PublicKey(), key); err == nil {
		t.Error("NOC without node ID issued")
	}
	bad.Subject = dn(nodeID(0xABCDABCDABCDABCD))
	if _, err := NewNOC(bad, nocKey.PublicKey(), key); !errors.Is(err, ErrWrongDN) {
		t.Errorf("NOC without fabric ID: %v", err)
	}
	bad = tmpl
	bad.Issuer = dn(nodeID(0x8888999944442222), fabricID(0xFAB00000FAB00001))
	if _, err := NewNOC(bad, nocKey.PublicKey(), key); err == nil {
		t.Error("NOC issued by a node")
	}
}

// TestChipCert_GenerateNOCICA, TestChipCert.cpp:1582: TLV and DER forms convert both ways.
func TestCHIPGenerateNOCICA(t *testing.T) {
	key, nocKey := newKey(t), newKey(t)
	c, err := NewNOC(Template{SerialNumber: []byte{0xbc, 0x6b, 0x7d}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(Attr{Tag: AttrCommonName, String: "Test NOC"}, nodeID(0xAAAABBBBCCCCDDDD), fabricID(0xFAB00000FAB00001),
			Attr{Tag: AttrGivenName | AttrPrintable, String: "John"}, Attr{Tag: AttrName | AttrPrintable, String: "Smith"}),
		Issuer: dn(icacID(0x8888999944442222), fabricID(0xFAB00000FAB00001)),
	}, nocKey.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.EncodeTLV()
	if err != nil {
		t.Fatal(err)
	}
	der, _ := c.EncodeDER()
	if back, err := ConvertTLVToDER(b); err != nil || !bytes.Equal(back, der) {
		t.Fatalf("%v", err)
	}
}

// TestChipCert_GenerateVidVerificationSignerCert, TestChipCert.cpp:1628.
func TestCHIPGenerateVVSC(t *testing.T) {
	key, vvsKey := newKey(t), newKey(t)
	tmpl := Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(Attr{Tag: AttrMatterVVSID, Value: 0xEECDABCDABCDABCD}), Issuer: dn(rcacID(0x43215678FEDCABCD))}
	for _, future := range [][][]byte{nil, {subjectAltNameExt}} {
		tmpl.Future = future
		c, err := NewVVSC(tmpl, vvsKey.PublicKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		back := roundTrip(t, c)
		if typ, _ := back.Type(); typ != TypeVIDVerificationSigner {
			t.Fatalf("type %v", typ)
		}
		if id, _ := back.Subject.ID(); id != 0xEECDABCDABCDABCD {
			t.Fatalf("ID %X", id)
		}
	}
	bad := tmpl
	bad.Subject = dn(nodeID(0xABCDABCDABCDABCD))
	if _, err := NewVVSC(bad, vvsKey.PublicKey(), key); err == nil {
		t.Error("VVSC with node ID issued")
	}
	bad.Subject = dn(fabricID(0xFAB00000FAB00001))
	if _, err := NewVVSC(bad, vvsKey.PublicKey(), key); err == nil {
		t.Error("VVSC with fabric ID issued")
	}
	bad = tmpl
	bad.SerialNumber = []byte{0}
	if _, err := NewVVSC(bad, vvsKey.PublicKey(), key); err == nil {
		t.Error("serial number 0 accepted")
	}
}

// TestChipCert_VerifyGeneratedCerts (:1704) and VerifyGeneratedCertsNoICA (:1781).
func TestCHIPVerifyGeneratedCerts(t *testing.T) {
	rootKey, icaKey, nocKey := newKey(t), newKey(t), newKey(t)
	root := dn(rcacID(0xAAAABBBBCCCCDDDD), fabricID(0xFAB0000000008888))
	ica := dn(icacID(0xAABBCCDDAABBCCDD), fabricID(0xFAB0000000008888))
	rcac, err := NewRCAC(Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd, Subject: root, Issuer: root}, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	icac, err := NewICAC(Template{SerialNumber: []byte{0x30, 0x39}, NotBefore: genStart, NotAfter: genEnd, Subject: ica, Issuer: root}, icaKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	noc, err := NewNOC(Template{SerialNumber: []byte{0x01, 0xe2, 0x40}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(nodeID(0xAABBCCDDAABBCCDD), fabricID(0xFAB0000000008888)), Issuer: ica}, nocKey.PublicKey(), icaKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOperational(roundTrip(t, rcac), roundTrip(t, icac), roundTrip(t, noc), VerifyOptions{Now: utc(2022, 1, 1)}); err != nil {
		t.Fatal(err)
	}

	root = dn(Attr{Tag: AttrCommonName, String: "Test Root Operational Cert"}, rcacID(0xAAAABBBBCCCCDDDD), fabricID(0xFAB0000000008888))
	rcac, err = NewRCAC(Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd, Subject: root, Issuer: root}, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	noc, err = NewNOC(Template{SerialNumber: []byte{0x04, 0xd2}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(Attr{Tag: AttrCommonName | AttrPrintable, String: "Test NOC"}, nodeID(0xAABBCCDDAABBCCDD),
			fabricID(0xFAB0000000008888), Attr{Tag: AttrMatterNOCCAT, Value: 0xABCD0010}), Issuer: root}, nocKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	op, err := VerifyOperational(roundTrip(t, rcac), nil, roundTrip(t, noc), VerifyOptions{Now: utc(2022, 1, 1)})
	if err != nil || len(op.CATs) != 1 || op.CATs[0] != 0xABCD0010 {
		t.Fatalf("%+v %v", op, err)
	}
	// A different fabric ID in the root fails the chain (spec 6.5.6.3).
	other := dn(rcacID(0xAAAABBBBCCCCDDDD), fabricID(0xFAB0000000009999))
	rcac, _ = NewRCAC(Template{SerialNumber: []byte{1}, NotBefore: genStart, NotAfter: genEnd, Subject: other, Issuer: other}, rootKey)
	noc, _ = NewNOC(Template{SerialNumber: []byte{1}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(nodeID(1), fabricID(0xFAB0000000008888)), Issuer: other}, nocKey.PublicKey(), rootKey)
	if _, err := VerifyOperational(rcac, nil, noc, VerifyOptions{}); !errors.Is(err, ErrWrongDN) {
		t.Errorf("fabric ID mismatch: %v", err)
	}
}

// TestChipCert_CATIdentifierZeroIsValid, TestChipCert.cpp:2109.
func TestCHIPCATIdentifierZeroIsValid(t *testing.T) {
	key, nocKey := newKey(t), newKey(t)
	noc, err := NewNOC(Template{SerialNumber: []byte{1}, NotBefore: genStart, NotAfter: genEnd,
		Subject: dn(nodeID(0xDEDEDEDE00010001), fabricID(0xFAB000000000001D), Attr{Tag: AttrMatterNOCCAT, Value: 0x00000001}),
		Issuer:  dn(rcacID(0x8888999944442222))}, nocKey.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cats, err := roundTrip(t, noc).Subject.CATs()
	if err != nil || len(cats) != 1 || cats[0] != 1 {
		t.Fatalf("%X %v", cats, err)
	}
}

// Issued certificates have the key identifiers of spec 6.5.11.4-5 and RCAC AKID = SKID (6.5.12).
func TestSpecIssuedKeyIdentifiers(t *testing.T) {
	// Spec 6.5.15.1: SKID of the example root key.
	if c, _ := ParseTLV(specRCACTLV); !bytes.Equal(KeyID(c.PublicKey), c.SubjectKeyID()) {
		t.Fatal("KeyID does not match the 6.5.15.1 SKID")
	}
	key := newKey(t)
	root := dn(rcacID(1))
	c, err := NewRCAC(Template{SerialNumber: []byte{1}, Subject: root, Issuer: root}, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.SubjectKeyID(), KeyID(key.PublicKey())) || !bytes.Equal(c.AuthorityKeyID(), c.SubjectKeyID()) {
		t.Fatal("key identifiers")
	}
}

// A hand-built DN string too long for any certificate is refused, before DER lengths overflow.
func TestLongDNStringRefused(t *testing.T) {
	c, _ := ParseTLV(specNOCTLV)
	c.tbs = nil
	c.Subject = append(c.Subject, Attr{Tag: AttrCommonName, String: string(bytes.Repeat([]byte{'a'}, 70000))})
	_, err := c.TBS()
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("70000-byte common name: %v", err)
	}
}

// Path search is bounded: at most MaxSetSize certificates, paths of at most three.
func TestSetLimits(t *testing.T) {
	rootKey, ica1Key, ica2Key, nocKey := newKey(t), newKey(t), newKey(t), newKey(t)
	root := dn(rcacID(1))
	tmpl := func(s, i DN) Template { return Template{SerialNumber: []byte{1}, Subject: s, Issuer: i} }
	rcac, _ := NewRCAC(tmpl(root, root), rootKey)
	ica1, _ := NewICAC(tmpl(dn(icacID(1)), root), ica1Key.PublicKey(), rootKey)
	// ica2 is re-issued by ica1, which the issuance helpers refuse to do.
	ica2, _ := NewICAC(tmpl(dn(icacID(2)), root), ica2Key.PublicKey(), rootKey)
	ica2.Issuer, ica2.tbs = ica1.Subject, nil
	ica2.ext(ExtAuthorityKeyID).KeyID = KeyID(ica1Key.PublicKey())
	tbs, err := ica2.TBS()
	if err != nil {
		t.Fatal(err)
	}
	if ica2.Signature, err = ica1Key.Sign(tbs); err != nil {
		t.Fatal(err)
	}
	noc, _ := NewNOC(tmpl(dn(nodeID(1), fabricID(1)), ica2.Subject), nocKey.PublicKey(), ica2Key)
	var s Set
	for i, c := range []*Cert{rcac, ica1, ica2, noc} {
		if err := s.Add(c, i == 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Validate(ica2, VerifyOptions{}); err != nil {
		t.Fatalf("ICAC two below the root: %v", err)
	}
	if _, err := s.Validate(noc, VerifyOptions{}); !errors.Is(err, ErrCANotFound) {
		t.Errorf("four-certificate path: %v", err)
	}
	for i := 0; s.Len() < MaxSetSize; i++ {
		c, _ := NewNOC(tmpl(dn(nodeID(uint64(2+i)), fabricID(1)), root), nocKey.PublicKey(), rootKey)
		if err := s.Add(c, false); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := NewNOC(tmpl(dn(nodeID(99), fabricID(1)), root), nocKey.PublicKey(), rootKey)
	if err := s.Add(c, false); !errors.Is(err, ErrTooLarge) {
		t.Errorf("certificate %d: %v", MaxSetSize+1, err)
	}
}

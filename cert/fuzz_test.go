package cert

import (
	"bytes"
	"testing"
)

// Fuzz targets for everything that parses certificates from the network.

func FuzzParseTLV(f *testing.F) {
	for _, b := range [][]byte{specRCACTLV, specICACTLV, specNOCTLV} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseTLV(b)
		if err != nil {
			return
		}
		enc, err := c.EncodeTLV()
		if err != nil || !bytes.Equal(enc, b) {
			t.Fatalf("decoded but does not encode to the same bytes: %v", err)
		}
		der, err := c.EncodeDER()
		if err != nil {
			t.Fatalf("decoded but has no DER form: %v", err)
		}
		back, err := ConvertDERToTLV(der)
		if err != nil || !bytes.Equal(back, enc) {
			t.Fatalf("DER form does not convert back: %v\n%x\n%x", err, back, enc)
		}
		_, _ = c.Type()
		_ = ValidateRCAC(c)
		_ = ValidateICAC(c)
		_ = ValidateNOC(c)
	})
}

func FuzzParseDER(f *testing.F) {
	for _, b := range [][]byte{specRCACDER, specICACDER, specNOCDER} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := ParseDER(der)
		if err != nil {
			return
		}
		b, err := c.EncodeTLV()
		if err != nil {
			t.Fatalf("decoded but has no TLV form: %v", err)
		}
		back, err := ConvertTLVToDER(b)
		if err != nil || !bytes.Equal(back, der) {
			t.Fatalf("accepted a DER form that does not round-trip: %v\n%x\n%x", err, back, der)
		}
	})
}

func FuzzParseCSR(f *testing.F) {
	f.Add(specF3Elements[4:225])
	f.Fuzz(func(t *testing.T, der []byte) {
		pub, err := ParseCSR(der)
		if err == nil && len(pub) != 65 {
			t.Fatalf("public key of %d bytes", len(pub))
		}
	})
}

func FuzzDecodeNOCSRElements(f *testing.F) {
	f.Add(specF3Elements)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := DecodeNOCSRElements(b)
		if err != nil {
			return
		}
		enc, err := e.Encode()
		if err != nil {
			t.Fatalf("decoded but does not encode: %v", err)
		}
		again, err := DecodeNOCSRElements(enc)
		if err != nil || !bytes.Equal(again.CSR, e.CSR) || !bytes.Equal(again.CSRNonce, e.CSRNonce) {
			t.Fatalf("re-encoding changed the elements: %v", err)
		}
	})
}

func FuzzParseCD(f *testing.F) {
	f.Add(specF1CMS1)
	f.Add(specF1CMS2)
	f.Fuzz(func(t *testing.T, b []byte) {
		cd, err := ParseCD(b)
		if err != nil {
			return
		}
		if len(cd.KeyID) != KeyIDSize || len(cd.Signature) != 64 {
			t.Fatalf("%+v", cd)
		}
		_, _ = cd.Elements()
	})
}

func FuzzDecodeCertificationElements(f *testing.F) {
	f.Add(specF1Content1)
	f.Add(specF1Content2)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := DecodeCertificationElements(b)
		if err != nil {
			return
		}
		enc, err := e.Encode()
		if err != nil {
			t.Fatalf("decoded but does not encode: %v", err)
		}
		if again, err := DecodeCertificationElements(enc); err != nil || !equalElements(again, e) {
			t.Fatalf("re-encoding changed the elements: %v", err)
		}
	})
}

func FuzzDecodeAttestationElements(f *testing.F) {
	f.Add(specF2Elements)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := DecodeAttestationElements(b)
		if err != nil {
			return
		}
		enc, err := e.Encode()
		if err != nil {
			t.Fatalf("decoded but does not encode: %v", err)
		}
		if again, err := DecodeAttestationElements(enc); err != nil || again.Timestamp != e.Timestamp ||
			!bytes.Equal(again.CertificationDeclaration, e.CertificationDeclaration) {
			t.Fatalf("re-encoding changed the elements: %v", err)
		}
	})
}

func FuzzParseAttestationCert(f *testing.F) {
	for _, b := range [][]byte{specDAC, specDACFallback, specPAI, specPAA} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		a, err := ParseAttestationCert(der)
		if err != nil {
			return
		}
		for _, k := range []AttestationKind{KindDAC, KindPAI, KindPAA} {
			_ = a.checkProfile(k.String())
		}
		_ = VerifyPath(a, nil, a)
	})
}

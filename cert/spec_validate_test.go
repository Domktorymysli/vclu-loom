package cert

// Validation rules of Matter Core Specification 1.6.1 chapter 6 on the spec's own examples.

import (
	"errors"
	"testing"
)

// Spec 6.5.15: the example RCAC, ICAC and NOC form a valid chain.
func TestSpecExampleChain(t *testing.T) {
	rcac, _ := ParseTLV(specRCACTLV)
	icac, _ := ParseTLV(specICACTLV)
	noc, _ := ParseTLV(specNOCTLV)
	op, err := VerifyOperational(rcac, icac, noc, VerifyOptions{Now: utc(2021, 6, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if op.NodeID != 0xDEDEDEDE00010001 || op.FabricID != 0xFAB000000000001D || len(op.CATs) != 0 {
		t.Errorf("identity %+v", op)
	}
	if _, err := VerifyOperational(rcac, icac, noc, VerifyOptions{Now: utc(2041, 1, 1)}); !errors.Is(err, ErrExpired) {
		t.Errorf("after not-after: %v", err)
	}
	if _, err := VerifyOperational(rcac, nil, noc, VerifyOptions{}); !errors.Is(err, ErrCANotFound) {
		t.Errorf("without the ICAC: %v", err)
	}
}

// Spec 6.5.11.6: a critical extension that is not understood fails validation.
func TestSpecCriticalFutureExtension(t *testing.T) {
	c, _ := ParseTLV(specNOCTLV)
	c.Extensions = append(c.Extensions, Extension{Kind: ExtFuture, PathLen: -1,
		Raw: hx("30 0f 06 03 55 1d 11 01 01 ff 04 05 30 03 82 01 2a")})
	if err := ValidateNOC(c); !errors.Is(err, ErrUsage) {
		t.Errorf("critical future extension: %v", err)
	}
	c.Extensions[len(c.Extensions)-1].Raw = hx("30 0c 06 03 55 1d 11 04 05 30 03 82 01 2a")
	if err := ValidateNOC(c); err != nil {
		t.Errorf("non-critical future extension: %v", err)
	}
}

// Spec 6.5.12: the per-type extension rules on the 6.5.15 examples.
func TestSpecExtensionRules(t *testing.T) {
	noc, _ := ParseTLV(specNOCTLV)
	rcac, _ := ParseTLV(specRCACTLV)
	icac, _ := ParseTLV(specICACTLV)
	if ValidateNOC(noc) != nil || ValidateRCAC(rcac) != nil || ValidateICAC(icac) != nil {
		t.Fatal("spec examples rejected")
	}
	for name, f := range map[string]func(c *Cert){
		"NOC without EKU":          func(c *Cert) { c.Extensions = c.Extensions[:2] },
		"NOC with keyCertSign":     func(c *Cert) { c.ext(ExtKeyUsage).KeyUsage |= KeyCertSign },
		"NOC is-ca":                func(c *Cert) { c.ext(ExtBasicConstraints).IsCA = true },
		"NOC one key purpose":      func(c *Cert) { c.ext(ExtExtendedKeyUsage).KeyPurposes = []KeyPurpose{ClientAuth} },
		"NOC without AKID":         func(c *Cert) { c.Extensions = c.Extensions[:4] },
		"NOC with codeSigning too": func(c *Cert) { c.ext(ExtExtendedKeyUsage).KeyPurposes = append(c.KeyPurposes(), CodeSigning) },
	} {
		c, _ := ParseTLV(specNOCTLV)
		f(c)
		if ValidateNOC(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, f := range map[string]func(c *Cert){
		"CA without CRLSign": func(c *Cert) { c.ext(ExtKeyUsage).KeyUsage = KeyCertSign },
		"CA with keyAgree":   func(c *Cert) { c.ext(ExtKeyUsage).KeyUsage |= KeyAgreement },
		"CA with EKU": func(c *Cert) {
			c.Extensions = append(c.Extensions, Extension{Kind: ExtExtendedKeyUsage, KeyPurposes: []KeyPurpose{ServerAuth}})
		},
		"CA is-ca false":      func(c *Cert) { c.ext(ExtBasicConstraints).IsCA = false },
		"RCAC AKID != SKID":   func(c *Cert) { c.ext(ExtAuthorityKeyID).KeyID = icac.SubjectKeyID() },
		"RCAC bad signature":  func(c *Cert) { c.Signature = icac.Signature },
		"RCAC subject is ICA": func(c *Cert) { c.Subject = icac.Subject },
	} {
		c, _ := ParseTLV(specRCACTLV)
		c.tbs = nil
		f(c)
		if ValidateRCAC(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// digitalSignature is allowed on a CA in addition to keyCertSign and CRLSign.
	c, _ := ParseTLV(specICACTLV)
	c.ext(ExtKeyUsage).KeyUsage |= DigitalSignature
	if err := ValidateICAC(c); err != nil {
		t.Errorf("CA with digitalSignature: %v", err)
	}
}

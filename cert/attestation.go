package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

var (
	oidMatterVID  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 37244, 2, 1}
	oidMatterPID  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 37244, 2, 2}
	oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}
)

// AttestationCert is a DAC, PAI or PAA (spec 6.2.2) with its Vendor and Product IDs.
type AttestationCert struct {
	X509      *x509.Certificate
	PublicKey []byte // 65-byte uncompressed point
	// Subject and issuer IDs (spec 6.2.2.2); the Has fields say whether each is present.
	VendorID, ProductID             uint16
	HasVendorID, HasProductID       bool
	IssuerVendorID, IssuerProductID uint16
	IssuerHasVID, IssuerHasPID      bool
	signature                       []byte // r || s
}

// ParseAttestationCert parses an attestation certificate and the rules common to DAC, PAI and
// PAA: v3, ecdsa-with-SHA256, P-256, at most 600 bytes (spec 6.1.3, 6.2.2.3-5).
func ParseAttestationCert(der []byte) (*AttestationCert, error) {
	if len(der) > MaxDERSize {
		return nil, ErrTooLarge
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if c.Version != 3 || c.SignatureAlgorithm != x509.ECDSAWithSHA256 || c.PublicKeyAlgorithm != x509.ECDSA {
		return nil, fmt.Errorf("%w: not a v3 ECDSA-SHA256 certificate", ErrInvalid)
	}
	if len(c.UnhandledCriticalExtensions) > 0 {
		return nil, fmt.Errorf("%w: unknown critical extension %v", ErrUsage, c.UnhandledCriticalExtensions[0])
	}
	for _, e := range c.Extensions {
		if e.Critical && (e.Id.Equal(oidExtNameConstraints) || e.Id.Equal(oidExtPolicyConstraints)) {
			return nil, fmt.Errorf("%w: critical %v is not enforced", ErrUsage, e.Id)
		}
	}
	pk, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve.Params().Name != "P-256" {
		return nil, fmt.Errorf("%w: public key is not P-256", ErrInvalid)
	}
	a := &AttestationCert{X509: c}
	if a.PublicKey, err = pk.Bytes(); err != nil {
		return nil, fmt.Errorf("%w: public key", ErrInvalid)
	}
	if a.signature, err = mcrypto.SignatureFromDER(c.Signature); err != nil {
		return nil, fmt.Errorf("%w: signature", ErrInvalid)
	}
	if a.VendorID, a.HasVendorID, a.ProductID, a.HasProductID, err = vidPID(c.Subject.Names); err != nil {
		return nil, fmt.Errorf("subject: %w", err)
	}
	if a.IssuerVendorID, a.IssuerHasVID, a.IssuerProductID, a.IssuerHasPID, err = vidPID(c.Issuer.Names); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	return a, nil
}

// vidPID extracts Vendor and Product ID from one DN field (spec 6.2.2.2): the Matter OIDs if
// either appears, otherwise the "fallback method" in commonName.
func vidPID(names []pkix.AttributeTypeAndValue) (vid uint16, hasVID bool, pid uint16, hasPID bool, err error) {
	matter := false
	for _, n := range names {
		var dst *uint16
		var has *bool
		switch {
		case n.Type.Equal(oidMatterVID):
			dst, has = &vid, &hasVID
		case n.Type.Equal(oidMatterPID):
			dst, has = &pid, &hasPID
		default:
			continue
		}
		matter = true
		s, ok := n.Value.(string)
		v, okHex := parseUpperHex([]byte(s), 4)
		if !ok || !okHex || *has {
			return 0, false, 0, false, fmt.Errorf("%w: Vendor or Product ID attribute", ErrInvalid)
		}
		*dst, *has = uint16(v), true
	}
	if matter {
		return vid, hasVID, pid, hasPID, nil
	}
	for _, n := range names {
		s, ok := n.Value.(string)
		if !n.Type.Equal(oidCommonName) || !ok {
			continue
		}
		if !hasVID {
			if vid, hasVID, err = fallbackID(s, "Mvid:"); err != nil {
				return
			}
		}
		if !hasPID {
			if pid, hasPID, err = fallbackID(s, "Mpid:"); err != nil {
				return
			}
		}
	}
	return vid, hasVID, pid, hasPID, nil
}

// fallbackID finds the leftmost prefix followed by exactly 4 uppercase hex digits; a prefix
// without any valid match makes the field invalid (spec 6.2.2.2 fallback method).
func fallbackID(cn, prefix string) (uint16, bool, error) {
	found := false
	for i := 0; ; {
		j := strings.Index(cn[i:], prefix)
		if j < 0 {
			break
		}
		found = true
		at := i + j + len(prefix)
		if at+4 <= len(cn) {
			if v, ok := parseUpperHex([]byte(cn[at:at+4]), 4); ok {
				return uint16(v), true, nil
			}
		}
		i = i + j + 1
	}
	if found {
		return 0, false, fmt.Errorf("%w: %q has %s without 4 uppercase hex digits", ErrInvalid, cn, prefix)
	}
	return 0, false, nil
}

// critical returns the critical flag of an extension, and whether it is present.
func (a *AttestationCert) critical(oid asn1.ObjectIdentifier) (critical, present bool) {
	for _, e := range a.X509.Extensions {
		if e.Id.Equal(oid) {
			return e.Critical, true
		}
	}
	return false, false
}

var (
	oidExtBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtKeyUsageAttest   = asn1.ObjectIdentifier{2, 5, 29, 15}
	// crypto/x509 parses these but nothing here enforces them (RFC 5280 6.1)
	oidExtNameConstraints   = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidExtPolicyConstraints = asn1.ObjectIdentifier{2, 5, 29, 36}
)

// checkProfile applies the extension rules of spec 6.2.2.3 (DAC), 6.2.2.4 (PAI) or 6.2.2.5 (PAA).
func (a *AttestationCert) checkProfile(kind string) error {
	c := a.X509
	bc, hasBC := a.critical(oidExtBasicConstraints)
	ku, hasKU := a.critical(oidExtKeyUsageAttest)
	if !hasBC || !bc || !hasKU || !ku || len(c.SubjectKeyId) != KeyIDSize {
		return fmt.Errorf("%w: %s basic constraints, key usage or SKID", ErrInvalid, kind)
	}
	caUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	switch kind {
	case "DAC":
		if c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature || len(c.AuthorityKeyId) != KeyIDSize {
			return fmt.Errorf("%w: DAC profile", ErrInvalid)
		}
		if !a.HasVendorID || !a.HasProductID || !a.IssuerHasVID {
			return fmt.Errorf("%w: DAC Vendor/Product ID", ErrInvalid)
		}
		if a.IssuerVendorID != a.VendorID || (a.IssuerHasPID && a.IssuerProductID != a.ProductID) {
			return fmt.Errorf("%w: DAC subject and issuer IDs differ", ErrInvalid)
		}
	case "PAI":
		if !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || c.KeyUsage&caUsage != caUsage ||
			c.KeyUsage&^(caUsage|x509.KeyUsageDigitalSignature) != 0 || len(c.AuthorityKeyId) != KeyIDSize {
			return fmt.Errorf("%w: PAI profile", ErrInvalid)
		}
		if !a.HasVendorID || (a.IssuerHasVID && a.IssuerVendorID != a.VendorID) || a.IssuerHasPID {
			return fmt.Errorf("%w: PAI Vendor/Product ID", ErrInvalid)
		}
	case "PAA":
		if !c.IsCA || (c.MaxPathLen != -1 && c.MaxPathLen != 1) || c.KeyUsage&caUsage != caUsage ||
			c.KeyUsage&^(caUsage|x509.KeyUsageDigitalSignature) != 0 {
			return fmt.Errorf("%w: PAA profile", ErrInvalid)
		}
		if a.HasProductID || a.IssuerHasPID || !bytes.Equal(c.RawIssuer, c.RawSubject) {
			return fmt.Errorf("%w: PAA subject", ErrInvalid)
		}
	}
	return nil
}

// signedBy checks issuer and signature; the issuer field must equal the CA's subject byte for
// byte, and the key identifiers must agree when both are present.
func (a *AttestationCert) signedBy(ca *AttestationCert) error {
	akid, skid := a.X509.AuthorityKeyId, ca.X509.SubjectKeyId
	if !bytes.Equal(a.X509.RawIssuer, ca.X509.RawSubject) || (len(akid) > 0 && len(skid) > 0 && !bytes.Equal(akid, skid)) {
		return fmt.Errorf("%w: issuer does not match", ErrCANotFound)
	}
	if !mcrypto.Verify(ca.PublicKey, a.X509.RawTBSCertificate, a.signature) {
		return ErrSignature
	}
	return nil
}

func validAt(c *x509.Certificate, t time.Time) bool {
	return !t.Before(c.NotBefore) && !t.After(c.NotAfter)
}

// AttestationKind selects the profile of spec 6.2.2.3-5.
type AttestationKind uint8

const (
	KindDAC AttestationKind = iota + 1
	KindPAI
	KindPAA
)

func (k AttestationKind) String() string {
	switch k {
	case KindDAC:
		return "DAC"
	case KindPAI:
		return "PAI"
	case KindPAA:
		return "PAA"
	}
	return "unknown"
}

// CheckAttestationFormat parses der and applies the profile of its kind (spec 6.2.2.3-5).
func CheckAttestationFormat(der []byte, kind AttestationKind) (*AttestationCert, error) {
	if kind < KindDAC || kind > KindPAA {
		return nil, ErrInvalid
	}
	a, err := ParseAttestationCert(der)
	if err != nil {
		return nil, err
	}
	return a, a.checkProfile(kind.String())
}

// ValidAtIssuance reports whether c was valid at ref's notBefore (spec 6.2.3.1: the chain is
// validated with respect to the DAC's issuing time).
func ValidAtIssuance(ref, c *AttestationCert) error {
	if !validAt(c.X509, ref.X509.NotBefore) {
		return fmt.Errorf("%w: not valid at %v", ErrExpired, ref.X509.NotBefore)
	}
	return nil
}

// VerifyPath validates leaf → (ica) → root as an X.509 path at the leaf's notBefore (spec
// 3.5.5 Crypto_VerifyChainDER, 6.2.3.1): names, signatures, CA flags, key usage, path length
// and validity. ica may be nil. Matter profiles are not checked here.
func VerifyPath(root, ica, leaf *AttestationCert) error {
	chain := []*AttestationCert{leaf}
	if ica != nil {
		chain = append(chain, ica)
	}
	chain = append(chain, root)
	for _, c := range chain {
		if err := ValidAtIssuance(leaf, c); err != nil {
			return err
		}
	}
	for i := 1; i < len(chain); i++ {
		ca := chain[i].X509
		if !ca.BasicConstraintsValid || !ca.IsCA || (ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0) {
			return fmt.Errorf("%w: issuer is not a CA", ErrUsage)
		}
		if ca.MaxPathLen >= 0 && i-1 > ca.MaxPathLen {
			return ErrPathLen
		}
		if err := chain[i-1].signedBy(chain[i]); err != nil {
			return err
		}
	}
	return nil
}

// PAAStore holds trusted PAAs by subject key identifier (spec 6.2.3.1).
type PAAStore map[string]*AttestationCert

// Add parses a PAA, checks its profile and self-signature and adds it.
func (s PAAStore) Add(der []byte) error {
	a, err := ParseAttestationCert(der)
	if err != nil {
		return err
	}
	if err := a.checkProfile("PAA"); err != nil {
		return err
	}
	if !mcrypto.Verify(a.PublicKey, a.X509.RawTBSCertificate, a.signature) {
		return ErrSignature
	}
	s[string(a.X509.SubjectKeyId)] = a
	return nil
}

// Lookup returns the PAA with this subject key identifier.
func (s PAAStore) Lookup(skid []byte) (*AttestationCert, error) {
	if len(skid) != KeyIDSize {
		return nil, ErrInvalid
	}
	a, ok := s[string(skid)]
	if !ok {
		return nil, ErrCANotFound
	}
	return a, nil
}

// AttestationChain is a validated DAC → PAI → PAA path.
type AttestationChain struct {
	DAC, PAI, PAA *AttestationCert
}

// VerifyAttestationChain validates DAC and PAI against the PAA store (spec 6.2.3.1): profiles,
// a path of exactly three, signatures, validity at the DAC's notBefore, Vendor ID rules.
// Revocation is not checked.
func VerifyAttestationChain(dacDER, paiDER []byte, paas PAAStore) (*AttestationChain, error) {
	dac, err := ParseAttestationCert(dacDER)
	if err != nil {
		return nil, fmt.Errorf("DAC: %w", err)
	}
	pai, err := ParseAttestationCert(paiDER)
	if err != nil {
		return nil, fmt.Errorf("PAI: %w", err)
	}
	if err := dac.checkProfile("DAC"); err != nil {
		return nil, err
	}
	if err := pai.checkProfile("PAI"); err != nil {
		return nil, err
	}
	paa, err := paas.Lookup(pai.X509.AuthorityKeyId)
	if err != nil {
		return nil, fmt.Errorf("PAA: %w", err)
	}
	if err := VerifyPath(paa, pai, dac); err != nil {
		return nil, err
	}
	if dac.VendorID != pai.VendorID || (pai.HasProductID && pai.ProductID != dac.ProductID) {
		return nil, fmt.Errorf("%w: DAC and PAI Vendor/Product IDs differ", ErrInvalid)
	}
	if paa.HasVendorID && paa.VendorID != pai.VendorID {
		return nil, fmt.Errorf("%w: PAA and PAI Vendor IDs differ", ErrInvalid)
	}
	return &AttestationChain{DAC: dac, PAI: pai, PAA: paa}, nil
}

// AttestationElements is the attestation-elements structure (spec 11.18.4.6).
type AttestationElements struct {
	CertificationDeclaration []byte
	AttestationNonce         []byte
	Timestamp                uint32
	FirmwareInformation      []byte // nil when absent
}

// Encode returns the attestation_elements_message (without vendor fields).
func (e *AttestationElements) Encode() ([]byte, error) {
	if len(e.AttestationNonce) != NonceSize {
		return nil, ErrInvalid
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), e.CertificationDeclaration)
	w.OctetString(tlv.Context(2), e.AttestationNonce)
	w.Uint(tlv.Context(3), uint64(e.Timestamp))
	if e.FirmwareInformation != nil {
		w.OctetString(tlv.Context(4), e.FirmwareInformation)
	}
	w.End()
	b, err := w.Bytes()
	if err == nil && len(b) > RespMax {
		return nil, ErrTooLarge
	}
	return b, err
}

// DecodeAttestationElements decodes an attestation_elements_message; reserved context tags
// and vendor fields (fully qualified tags) are skipped.
func DecodeAttestationElements(b []byte) (*AttestationElements, error) {
	if len(b) > RespMax {
		return nil, ErrTooLarge
	}
	e := &AttestationElements{}
	hasTimestamp := false
	err := decodeElements(b, func(r *tlv.Reader, n uint32) error {
		var err error
		var v []byte
		switch n {
		case 1:
			v, err = r.OctetString()
			e.CertificationDeclaration = bytes.Clone(v)
		case 2:
			v, err = r.OctetString()
			e.AttestationNonce = bytes.Clone(v)
		case 3:
			var t uint64
			if t, err = r.Uint(); err == nil && t > 0xffffffff {
				err = ErrInvalid
			}
			e.Timestamp, hasTimestamp = uint32(t), true
		case 4:
			v, err = r.OctetString()
			e.FirmwareInformation = bytes.Clone(v)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if e.CertificationDeclaration == nil || len(e.AttestationNonce) != NonceSize || !hasTimestamp {
		return nil, fmt.Errorf("%w: attestation-elements fields", ErrInvalid)
	}
	return e, nil
}

// AttestationInfo is what a commissioner holds after AttestationRequest and CertificateChainRequest.
type AttestationInfo struct {
	Elements, Challenge, Signature []byte // AttestationResponse and the session's challenge
	DAC, PAI                       []byte // DER
	Nonce                          []byte // the AttestationNonce the commissioner sent
	VendorID, ProductID            uint16 // Basic Information cluster
}

// Attestation is the outcome of a successful device attestation.
type Attestation struct {
	Chain    *AttestationChain
	Elements *AttestationElements
	CD       *CertificationElements
}

// VerifyAttestation runs the Attestation Information Validation of spec 6.2.3.1, without
// revocation, DCL lookups or firmware information.
func VerifyAttestation(info AttestationInfo, paas PAAStore, cdKeys CDKeys) (*Attestation, error) {
	chain, err := VerifyAttestationChain(info.DAC, info.PAI, paas)
	if err != nil {
		return nil, err
	}
	if !mcrypto.Verify(chain.DAC.PublicKey, TBS(info.Elements, info.Challenge), info.Signature) {
		return nil, fmt.Errorf("attestation signature: %w", ErrSignature)
	}
	elems, err := DecodeAttestationElements(info.Elements)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(elems.AttestationNonce, info.Nonce) {
		return nil, fmt.Errorf("%w: attestation nonce does not match", ErrInvalid)
	}
	cd, err := VerifyCD(elems.CertificationDeclaration, cdKeys)
	if err != nil {
		return nil, err
	}
	if err := CheckCD(cd, chain.DeviceInfo(info.VendorID, info.ProductID)); err != nil {
		return nil, err
	}
	return &Attestation{Chain: chain, Elements: elems, CD: cd}, nil
}

// DeviceInfo is what the Certification Declaration is checked against (spec 6.2.3.1).
type DeviceInfo struct {
	VendorID, ProductID       uint16 // Basic Information cluster
	DACVendorID, DACProductID uint16
	PAIVendorID, PAIProductID uint16
	PAIHasProductID           bool
	PAASubjectKeyID           []byte
}

// DeviceInfo collects the chain's IDs and the Basic Information Vendor and Product ID.
func (c *AttestationChain) DeviceInfo(vendorID, productID uint16) DeviceInfo {
	return DeviceInfo{
		VendorID: vendorID, ProductID: productID,
		DACVendorID: c.DAC.VendorID, DACProductID: c.DAC.ProductID,
		PAIVendorID: c.PAI.VendorID, PAIProductID: c.PAI.ProductID, PAIHasProductID: c.PAI.HasProductID,
		PAASubjectKeyID: c.PAA.X509.SubjectKeyId,
	}
}

// CheckCD applies the Certification Declaration rules of spec 6.2.3.1.
func CheckCD(cd *CertificationElements, d DeviceInfo) error {
	bad := func(what string) error { return fmt.Errorf("%w: certification declaration: %s", ErrInvalid, what) }
	if cd.FormatVersion != 1 {
		return bad("format_version")
	}
	if cd.VendorID != d.VendorID || !cd.HasProductID(d.ProductID) {
		return bad("vendor_id or product_id_array does not match Basic Information")
	}
	if cd.DACOrigin {
		if d.DACVendorID != cd.DACOriginVendorID || d.PAIVendorID != cd.DACOriginVendorID ||
			d.DACProductID != cd.DACOriginProductID || (d.PAIHasProductID && d.PAIProductID != cd.DACOriginProductID) {
			return bad("dac_origin IDs do not match the DAC chain")
		}
	} else if d.DACVendorID != cd.VendorID || d.PAIVendorID != cd.VendorID || !cd.HasProductID(d.DACProductID) ||
		(d.PAIHasProductID && !cd.HasProductID(d.PAIProductID)) {
		return bad("DAC chain IDs do not match")
	}
	if len(cd.AuthorizedPAAs) > 0 && !cd.HasAuthorizedPAA(d.PAASubjectKeyID) {
		return bad("PAA not in authorized_paa_list")
	}
	return nil
}

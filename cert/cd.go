package cert

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Limits of the certification-elements schema (spec 6.3.1).
const (
	MaxCDProductIDs      = 100
	MaxCDAuthorizedPAAs  = 10
	CDCertificateIDSize  = 19
	MaxCertificationDecl = 900 // RESP_MAX bounds the whole attestation_elements_message
)

// CertificationElements is the certification-elements structure of a Certification
// Declaration (spec 6.3.1).
type CertificationElements struct {
	FormatVersion       uint16
	VendorID            uint16
	ProductIDs          []uint16
	DeviceTypeID        uint32
	CertificateID       string
	SecurityLevel       uint8
	SecurityInformation uint16
	VersionNumber       uint16
	CertificationType   uint8
	// DACOrigin is set when dac_origin_vendor_id and dac_origin_product_id are present.
	DACOrigin          bool
	DACOriginVendorID  uint16
	DACOriginProductID uint16
	AuthorizedPAAs     [][]byte // SKIs of the PAAs allowed to root the DAC chain
}

// HasProductID reports whether pid is in product_id_array.
func (e *CertificationElements) HasProductID(pid uint16) bool {
	for _, p := range e.ProductIDs {
		if p == pid {
			return true
		}
	}
	return false
}

// HasAuthorizedPAA reports whether skid is in authorized_paa_list.
func (e *CertificationElements) HasAuthorizedPAA(skid []byte) bool {
	for _, p := range e.AuthorizedPAAs {
		if bytes.Equal(p, skid) {
			return true
		}
	}
	return false
}

// Encode returns the TLV cd_content (spec 6.3.1).
func (e *CertificationElements) Encode() ([]byte, error) {
	if len(e.ProductIDs) == 0 || len(e.ProductIDs) > MaxCDProductIDs || len(e.CertificateID) != CDCertificateIDSize ||
		len(e.AuthorizedPAAs) > MaxCDAuthorizedPAAs {
		return nil, ErrInvalid
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(0), uint64(e.FormatVersion))
	w.Uint(tlv.Context(1), uint64(e.VendorID))
	w.StartArray(tlv.Context(2))
	for _, p := range e.ProductIDs {
		w.Uint(tlv.Anonymous(), uint64(p))
	}
	w.End()
	w.Uint(tlv.Context(3), uint64(e.DeviceTypeID))
	w.String(tlv.Context(4), e.CertificateID)
	w.Uint(tlv.Context(5), uint64(e.SecurityLevel))
	w.Uint(tlv.Context(6), uint64(e.SecurityInformation))
	w.Uint(tlv.Context(7), uint64(e.VersionNumber))
	w.Uint(tlv.Context(8), uint64(e.CertificationType))
	if e.DACOrigin {
		w.Uint(tlv.Context(9), uint64(e.DACOriginVendorID))
		w.Uint(tlv.Context(10), uint64(e.DACOriginProductID))
	}
	if len(e.AuthorizedPAAs) > 0 {
		w.StartArray(tlv.Context(11))
		for _, p := range e.AuthorizedPAAs {
			if len(p) != KeyIDSize {
				return nil, ErrInvalid
			}
			w.OctetString(tlv.Anonymous(), p)
		}
		w.End()
	}
	w.End()
	return w.Bytes()
}

// DecodeCertificationElements decodes cd_content. Context tags after 11 are reserved and
// skipped (spec 6.3.1); anything else out of schema is an error.
func DecodeCertificationElements(b []byte) (*CertificationElements, error) {
	bad := func(what string) error { return fmt.Errorf("%w: certification elements: %s", ErrInvalid, what) }
	r := tlv.NewReader(b)
	if r.Next() != nil || r.Kind() != tlv.KindStruct || r.Tag() != tlv.Anonymous() || r.Enter() != nil {
		return nil, bad("not an anonymous structure")
	}
	e := &CertificationElements{}
	u := func(maxValue uint64) (uint64, error) {
		v, err := r.Uint()
		if err != nil || v > maxValue {
			return 0, bad(fmt.Sprintf("tag %v", r.Tag()))
		}
		return v, nil
	}
	next, seen := uint32(0), 0 // tag order; tags 0-8 are mandatory
	var hasOriginVID, hasOriginPID bool
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		t := r.Tag()
		if err != nil || t.Kind != tlv.TagContext || t.Number < next {
			return nil, bad("tag order")
		}
		next = t.Number + 1
		if t.Number <= 8 {
			seen |= 1 << t.Number
		}
		var v uint64
		switch t.Number {
		case 0:
			v, err = u(0xffff)
			e.FormatVersion = uint16(v)
		case 1:
			v, err = u(0xffff)
			e.VendorID = uint16(v)
		case 2:
			if r.Kind() != tlv.KindArray || r.Enter() != nil {
				return nil, bad("product_id_array")
			}
			for {
				if err := r.Next(); errors.Is(err, io.EOF) {
					break
				} else if err != nil {
					return nil, bad("product_id_array")
				}
				if v, err = u(0xffff); err != nil {
					return nil, err
				}
				if e.ProductIDs = append(e.ProductIDs, uint16(v)); len(e.ProductIDs) > MaxCDProductIDs {
					return nil, bad("product_id_array too long")
				}
			}
			if len(e.ProductIDs) == 0 || r.Exit() != nil {
				return nil, bad("product_id_array")
			}
		case 3:
			v, err = u(0xffffffff)
			e.DeviceTypeID = uint32(v)
		case 4:
			e.CertificateID, err = r.String()
			if err == nil && (len(e.CertificateID) != CDCertificateIDSize || strings.Contains(e.CertificateID, "\x00")) {
				err = bad("certificate_id length")
			}
		case 5:
			v, err = u(0xff)
			e.SecurityLevel = uint8(v)
		case 6:
			v, err = u(0xffff)
			e.SecurityInformation = uint16(v)
		case 7:
			v, err = u(0xffff)
			e.VersionNumber = uint16(v)
		case 8:
			v, err = u(0xff)
			e.CertificationType = uint8(v)
		case 9:
			v, err = u(0xffff)
			e.DACOriginVendorID, hasOriginVID = uint16(v), true
		case 10:
			v, err = u(0xffff)
			e.DACOriginProductID, hasOriginPID = uint16(v), true
		case 11:
			if r.Kind() != tlv.KindArray || r.Enter() != nil {
				return nil, bad("authorized_paa_list")
			}
			for {
				if err := r.Next(); errors.Is(err, io.EOF) {
					break
				}
				p, err := r.OctetString()
				if err != nil || len(p) != KeyIDSize {
					return nil, bad("authorized_paa_list")
				}
				if e.AuthorizedPAAs = append(e.AuthorizedPAAs, bytes.Clone(p)); len(e.AuthorizedPAAs) > MaxCDAuthorizedPAAs {
					return nil, bad("authorized_paa_list too long")
				}
			}
			if len(e.AuthorizedPAAs) == 0 || r.Exit() != nil {
				return nil, bad("authorized_paa_list")
			}
		}
		if err != nil {
			if errors.Is(err, ErrInvalid) {
				return nil, err
			}
			return nil, bad(fmt.Sprintf("tag %v", t))
		}
	}
	if seen != 1<<9-1 || r.Exit() != nil {
		return nil, bad("missing fields")
	}
	if err := r.Next(); !errors.Is(err, io.EOF) {
		return nil, bad("data after the structure")
	}
	// Both or neither of the DAC origin fields (spec 6.2.3.1).
	if hasOriginVID != hasOriginPID {
		return nil, bad("only one DAC origin field")
	}
	e.DACOrigin = hasOriginVID
	return e, nil
}

// Object identifiers of the CMS envelope (spec 6.3.1, RFC 5652).
var (
	oidSignedData = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	oidData       = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	oidSHA256     = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}
)

var algSHA256 = derElem(tagSequence, derElem(tagOID, oidSHA256))

// CertificationDeclaration is a parsed CMS SignedData CD (spec 6.3.1).
type CertificationDeclaration struct {
	Content   []byte // cd_content, the signed TLV
	KeyID     []byte // subjectKeyIdentifier of the signer
	Signature []byte // r || s over Content
}

// ParseCD parses the CMS envelope of a Certification Declaration without checking the signature.
func ParseCD(cms []byte) (*CertificationDeclaration, error) {
	bad := func(what string) error { return fmt.Errorf("%w: certification declaration: %s", ErrInvalid, what) }
	if len(cms) > MaxCertificationDecl {
		return nil, ErrTooLarge
	}
	top := &derReader{cms}
	ci, ok := top.sub(tagSequence)
	if !ok || !top.empty() {
		return nil, bad("ContentInfo")
	}
	if oid, ok := ci.readOID(); !ok || !bytes.Equal(oid, oidSignedData) {
		return nil, bad("content type")
	}
	explicit, ok := ci.sub(tagContext0)
	if !ok || !ci.empty() {
		return nil, bad("content")
	}
	sd, ok := explicit.sub(tagSequence)
	if !ok || !explicit.empty() {
		return nil, bad("SignedData")
	}
	if v, ok := sd.readSmallUint(255); !ok || v != 3 {
		return nil, bad("version")
	}
	if algs, ok := sd.read(tagSet); !ok || !bytes.Equal(algs, algSHA256) {
		return nil, bad("digestAlgorithms")
	}
	eci, ok := sd.sub(tagSequence)
	if !ok {
		return nil, bad("encapContentInfo")
	}
	if oid, ok := eci.readOID(); !ok || !bytes.Equal(oid, oidData) {
		return nil, bad("eContentType")
	}
	ec, ok := eci.sub(tagContext0)
	if !ok || !eci.empty() {
		return nil, bad("eContent")
	}
	content, ok := ec.read(tagOctetString)
	if !ok || !ec.empty() {
		return nil, bad("eContent")
	}
	signers, ok := sd.sub(tagSet)
	if !ok || !sd.empty() {
		return nil, bad("signerInfos")
	}
	si, ok := signers.sub(tagSequence)
	if !ok || !signers.empty() {
		return nil, bad("exactly one SignerInfo")
	}
	if v, ok := si.readSmallUint(255); !ok || v != 3 {
		return nil, bad("SignerInfo version")
	}
	kid, ok := si.read(tagImplicit0)
	if !ok || len(kid) != KeyIDSize {
		return nil, bad("subjectKeyIdentifier")
	}
	if _, alg, ok := si.readFull(tagSequence); !ok || !bytes.Equal(alg, algSHA256) {
		return nil, bad("digestAlgorithm")
	}
	if _, alg, ok := si.readFull(tagSequence); !ok || !bytes.Equal(alg, algECDSAWithSHA256) {
		return nil, bad("signatureAlgorithm")
	}
	sigDER, ok := si.read(tagOctetString)
	if !ok || !si.empty() {
		return nil, bad("signature")
	}
	sig, err := mcrypto.SignatureFromDER(sigDER)
	if err != nil {
		return nil, bad("signature")
	}
	return &CertificationDeclaration{Content: bytes.Clone(content), KeyID: bytes.Clone(kid), Signature: sig}, nil
}

// Verify checks the CD signature with the signer's public key.
func (cd *CertificationDeclaration) Verify(publicKey []byte) error {
	if !mcrypto.Verify(publicKey, cd.Content, cd.Signature) {
		return ErrSignature
	}
	return nil
}

// Elements decodes the signed content.
func (cd *CertificationDeclaration) Elements() (*CertificationElements, error) {
	return DecodeCertificationElements(cd.Content)
}

// SignCD wraps content in the CMS SignedData of spec 6.3.1, signed by key with signer keyID.
// Only CSA signs real CDs; this is for tests and test tooling.
func SignCD(content, keyID []byte, key *mcrypto.PrivateKey) ([]byte, error) {
	if len(keyID) != KeyIDSize {
		return nil, ErrInvalid
	}
	raw, err := key.Sign(content)
	if err != nil {
		return nil, err
	}
	sig, err := mcrypto.SignatureToDER(raw)
	if err != nil {
		return nil, err
	}
	version := []byte{tagInteger, 1, 3}
	signerInfo := derElem(tagSequence, version, derElem(tagImplicit0, keyID), algSHA256, algECDSAWithSHA256,
		derElem(tagOctetString, sig))
	signedData := derElem(tagSequence, version, derElem(tagSet, algSHA256),
		derElem(tagSequence, derElem(tagOID, oidData), derElem(tagContext0, derElem(tagOctetString, content))),
		derElem(tagSet, signerInfo))
	return derElem(tagSequence, derElem(tagOID, oidSignedData), derElem(tagContext0, signedData)), nil
}

// CDKeys maps a CD signer's key identifier to its public key.
type CDKeys map[string][]byte

// Add registers a signing key under its identifier.
func (k CDKeys) Add(keyID, publicKey []byte) error {
	if len(keyID) != KeyIDSize || mcrypto.ValidatePublicKey(publicKey) != nil {
		return ErrInvalid
	}
	k[string(keyID)] = bytes.Clone(publicKey)
	return nil
}

// VerifyCD parses a CD, finds its signer in keys and checks the signature (spec 6.2.3.1).
func VerifyCD(cms []byte, keys CDKeys) (*CertificationElements, error) {
	cd, err := ParseCD(cms)
	if err != nil {
		return nil, err
	}
	pub, ok := keys[string(cd.KeyID)]
	if !ok {
		return nil, fmt.Errorf("%w: CD signer %X unknown", ErrNotFound, cd.KeyID)
	}
	if err := cd.Verify(pub); err != nil {
		return nil, err
	}
	return cd.Elements()
}

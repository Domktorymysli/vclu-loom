package cert

import (
	"bytes"
	"errors"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// Size limits of spec 6.1.3 and 6.5.
const (
	MaxTLVSize    = 400 // Matter TLV form of a NOC, ICAC or RCAC
	MaxDERSize    = 600 // X.509 DER form of any Matter certificate
	MaxRDNs       = 5   // spec 6.5.6.3
	MaxSerialSize = 20  // spec 6.5.4
	KeyIDSize     = 20  // spec 6.1.2
	MaxCATs       = 3   // spec 6.5.6.3
)

var (
	// ErrInvalid: the encoding breaks the rules of spec 6.5 (or X.690 / RFC 5280 where they apply).
	ErrInvalid = errors.New("cert: invalid certificate")
	// ErrTooLarge: the certificate exceeds the sizes of spec 6.1.3.
	ErrTooLarge = errors.New("cert: certificate too large")
	// ErrWrongType: the certificate is not of the type required.
	ErrWrongType = errors.New("cert: wrong certificate type")
	// ErrWrongDN: the subject DN breaks the Matter DN rules (spec 6.5.6.3).
	ErrWrongDN = errors.New("cert: invalid distinguished name")
	// ErrNotFound: the requested attribute or extension is absent.
	ErrNotFound = errors.New("cert: not found")
	// ErrUsage: key usage, key purposes, CA flag or a critical extension forbid this use.
	ErrUsage = errors.New("cert: usage not allowed")
	// ErrNotYetValid and ErrExpired: the validity period excludes the effective time.
	ErrNotYetValid = errors.New("cert: not yet valid")
	ErrExpired     = errors.New("cert: expired")
	// ErrSignature: a signature does not verify.
	ErrSignature = errors.New("cert: invalid signature")
	// ErrCANotFound: no valid issuer chains to a trust anchor.
	ErrCANotFound = errors.New("cert: issuer not found")
	// ErrNotTrusted: the path ends in a self-signed certificate that is not a trust anchor.
	ErrNotTrusted = errors.New("cert: not trusted")
	// ErrPathLen: a CA's path length constraint is exceeded.
	ErrPathLen = errors.New("cert: path length constraint exceeded")
)

// Type is the certificate type given by the Matter attributes of the subject DN (spec 6.5.6.2).
type Type uint8

const (
	TypeNotSpecified Type = iota
	TypeRoot
	TypeICA
	TypeNode
	TypeFirmwareSigning
	TypeVIDVerificationSigner
	TypeNetworkIdentity // connectedhomeip per-device credential: subject is CN "*" only; not in spec 1.6.1
)

func (t Type) String() string {
	switch t {
	case TypeRoot:
		return "RCAC"
	case TypeICA:
		return "ICAC"
	case TypeNode:
		return "NOC"
	case TypeFirmwareSigning:
		return "firmware signing"
	case TypeVIDVerificationSigner:
		return "VVSC"
	case TypeNetworkIdentity:
		return "network identity"
	}
	return "not specified"
}

// KeyUsage is the key-usage bit set of spec 6.5.11.2.
type KeyUsage uint16

const (
	DigitalSignature KeyUsage = 1 << iota
	NonRepudiation
	KeyEncipherment
	DataEncipherment
	KeyAgreement
	KeyCertSign
	CRLSign
	EncipherOnly
	DecipherOnly

	keyUsageDefined = 1<<9 - 1
)

// KeyPurpose is a key-purpose-id of spec 6.5.11.3.
type KeyPurpose uint8

const (
	ServerAuth KeyPurpose = 1 + iota
	ClientAuth
	CodeSigning
	EmailProtection
	TimeStamping
	OCSPSigning
)

// keyPurposeOIDs maps a key purpose to the last arc of 1.3.6.1.5.5.7.3.x (Table 93).
var keyPurposeOIDs = [...]byte{ServerAuth: 1, ClientAuth: 2, CodeSigning: 3, EmailProtection: 4, TimeStamping: 8, OCSPSigning: 9}

// ExtensionKind is the TLV tag of an extension (spec 6.5.11, Table 92).
type ExtensionKind uint8

const (
	ExtBasicConstraints ExtensionKind = 1 + iota
	ExtKeyUsage
	ExtExtendedKeyUsage
	ExtSubjectKeyID
	ExtAuthorityKeyID
	ExtFuture
)

// Extension is one entry of the extensions list; only the fields of its Kind are set.
type Extension struct {
	Kind        ExtensionKind
	IsCA        bool         // basic constraints
	PathLen     int          // basic constraints; -1 when absent
	KeyUsage    KeyUsage     // key usage
	KeyPurposes []KeyPurpose // extended key usage, in certificate order
	KeyID       []byte       // subject or authority key identifier, 20 bytes
	Raw         []byte       // future extension: the DER Extension, OID included
}

// Cert is a Matter operational certificate (spec 6.5) in either form. Fields keep the
// encoding order, so converting between TLV and DER reproduces the signed bytes.
type Cert struct {
	SerialNumber []byte // DER INTEGER content, 1..20 bytes
	Issuer       DN
	NotBefore    uint32 // Matter epoch seconds (since 2000-01-01 UTC)
	NotAfter     uint32 // 0 means no well-defined expiration (spec 6.5.7)
	Subject      DN
	PublicKey    []byte // 65-byte uncompressed P-256 point
	Extensions   []Extension
	Signature    []byte // r || s over the DER TBSCertificate

	tbs []byte // DER TBSCertificate, filled by the parsers
}

// TBS returns the DER TBSCertificate, the bytes the signature covers.
func (c *Cert) TBS() ([]byte, error) {
	if c.tbs != nil {
		return c.tbs, nil
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	tbs, err := c.encodeTBS()
	if err != nil {
		return nil, err
	}
	c.tbs = tbs
	return tbs, nil
}

func (c *Cert) ext(k ExtensionKind) *Extension {
	for i := range c.Extensions {
		if c.Extensions[i].Kind == k {
			return &c.Extensions[i]
		}
	}
	return nil
}

// BasicConstraints returns the basic constraints; ok is false when the extension is absent.
func (c *Cert) BasicConstraints() (isCA bool, pathLen int, ok bool) {
	e := c.ext(ExtBasicConstraints)
	if e == nil {
		return false, -1, false
	}
	return e.IsCA, e.PathLen, true
}

// KeyUsage returns the key usage bits; ok is false when the extension is absent.
func (c *Cert) KeyUsage() (KeyUsage, bool) {
	e := c.ext(ExtKeyUsage)
	if e == nil {
		return 0, false
	}
	return e.KeyUsage, true
}

// KeyPurposes returns the extended key usage; nil when absent.
func (c *Cert) KeyPurposes() []KeyPurpose {
	if e := c.ext(ExtExtendedKeyUsage); e != nil {
		return e.KeyPurposes
	}
	return nil
}

// SubjectKeyID returns the subject key identifier, or nil.
func (c *Cert) SubjectKeyID() []byte {
	if e := c.ext(ExtSubjectKeyID); e != nil {
		return e.KeyID
	}
	return nil
}

// AuthorityKeyID returns the authority key identifier, or nil.
func (c *Cert) AuthorityKeyID() []byte {
	if e := c.ext(ExtAuthorityKeyID); e != nil {
		return e.KeyID
	}
	return nil
}

// Type returns the certificate type from the subject DN (spec 6.5.6.3).
func (c *Cert) Type() (Type, error) { return c.Subject.Type() }

// SelfSigned reports whether issuer and subject, and the key identifiers, are equal.
func (c *Cert) SelfSigned() bool {
	return c.Issuer.Equal(c.Subject) && bytes.Equal(c.AuthorityKeyID(), c.SubjectKeyID())
}

// CompressedFabricID is the 64-bit compressed fabric identifier of spec 4.3.2.2.
func CompressedFabricID(rootPublicKey []byte, fabricID uint64) (uint64, error) {
	if len(rootPublicKey) != mcrypto.PublicKeySize {
		return 0, ErrInvalid
	}
	var salt [8]byte
	for i := range salt {
		salt[i] = byte(fabricID >> (56 - 8*i))
	}
	out, err := mcrypto.KDF(rootPublicKey[1:], salt[:], []byte("CompressedFabric"), 8)
	if err != nil {
		return 0, err
	}
	var v uint64
	for _, b := range out {
		v = v<<8 | uint64(b)
	}
	return v, nil
}

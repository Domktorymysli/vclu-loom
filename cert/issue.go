package cert

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // key identifiers are SHA-1 by spec 6.5.11.4
	"fmt"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// Template holds the fields of a certificate to issue; extensions follow from the type.
type Template struct {
	SerialNumber []byte // unsigned big-endian, not zero; 20 bytes at most once encoded
	NotBefore    uint32 // Matter epoch seconds
	NotAfter     uint32 // 0: no well-defined expiration
	Subject      DN
	Issuer       DN
	Future       [][]byte // DER Extensions appended after the Matter ones
}

// KeyID is the key identifier of a public key: SHA-1 of the point (spec 6.5.11.4, RFC 5280 4.2.1.2 (1)).
func KeyID(publicKey []byte) []byte {
	h := sha1.Sum(publicKey) //nolint:gosec // see import
	return h[:]
}

// NewRCAC issues a self-signed root (spec 6.5.6.3, 6.5.12).
func NewRCAC(t Template, key *mcrypto.PrivateKey) (*Cert, error) {
	if !t.Issuer.Equal(t.Subject) {
		return nil, fmt.Errorf("%w: RCAC issuer must equal its subject", ErrInvalid)
	}
	return issue(t, TypeRoot, key.PublicKey(), key, caExtensions)
}

// NewICAC issues an intermediate CA for publicKey, signed by an RCAC's key.
func NewICAC(t Template, publicKey []byte, issuerKey *mcrypto.PrivateKey) (*Cert, error) {
	return issue(t, TypeICA, publicKey, issuerKey, caExtensions)
}

// NewNOC issues a node operational certificate for publicKey, signed by an RCAC or ICAC key.
func NewNOC(t Template, publicKey []byte, issuerKey *mcrypto.PrivateKey) (*Cert, error) {
	return issue(t, TypeNode, publicKey, issuerKey, func() []Extension {
		return []Extension{
			{Kind: ExtBasicConstraints, PathLen: -1},
			{Kind: ExtKeyUsage, KeyUsage: DigitalSignature, PathLen: -1},
			{Kind: ExtExtendedKeyUsage, KeyPurposes: []KeyPurpose{ClientAuth, ServerAuth}, PathLen: -1},
		}
	})
}

// NewVVSC issues a Vendor ID Verification Signer certificate (spec 6.4.5.4, 6.5.12).
func NewVVSC(t Template, publicKey []byte, issuerKey *mcrypto.PrivateKey) (*Cert, error) {
	return issue(t, TypeVIDVerificationSigner, publicKey, issuerKey, func() []Extension {
		return []Extension{
			{Kind: ExtBasicConstraints, PathLen: -1},
			{Kind: ExtKeyUsage, KeyUsage: DigitalSignature, PathLen: -1},
		}
	})
}

func caExtensions() []Extension {
	return []Extension{
		{Kind: ExtBasicConstraints, IsCA: true, PathLen: -1},
		{Kind: ExtKeyUsage, KeyUsage: KeyCertSign | CRLSign, PathLen: -1},
	}
}

func issue(t Template, typ Type, publicKey []byte, issuerKey *mcrypto.PrivateKey, exts func() []Extension) (*Cert, error) {
	got, err := t.Subject.Type()
	if err != nil {
		return nil, err
	}
	if got != typ {
		return nil, fmt.Errorf("%w: subject is %v, want %v", ErrWrongDN, got, typ)
	}
	it, err := t.Issuer.Type()
	if err != nil {
		return nil, err
	}
	if (it != TypeRoot && it != TypeICA) || (typ == TypeICA && it != TypeRoot) {
		return nil, fmt.Errorf("%w: issuer is %v", ErrInvalid, it)
	}
	if n := len(bytes.TrimLeft(t.SerialNumber, "\x00")); n == 0 || n > MaxSerialSize {
		return nil, fmt.Errorf("%w: serial number must be positive and fit 20 bytes", ErrInvalid)
	}
	c := &Cert{
		SerialNumber: derUint(t.SerialNumber)[2:],
		Issuer:       t.Issuer,
		NotBefore:    t.NotBefore,
		NotAfter:     t.NotAfter,
		Subject:      t.Subject,
		PublicKey:    publicKey,
		Extensions: append(exts(),
			Extension{Kind: ExtSubjectKeyID, KeyID: KeyID(publicKey), PathLen: -1},
			Extension{Kind: ExtAuthorityKeyID, KeyID: KeyID(issuerKey.PublicKey()), PathLen: -1}),
		Signature: make([]byte, mcrypto.SignatureSize), // placeholder for check
	}
	for _, f := range t.Future {
		c.Extensions = append(c.Extensions, Extension{Kind: ExtFuture, Raw: f, PathLen: -1})
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	tbs, err := c.encodeTBS()
	if err != nil {
		return nil, err
	}
	if c.Signature, err = issuerKey.Sign(tbs); err != nil {
		return nil, err
	}
	c.tbs = tbs
	if _, err := c.EncodeDER(); err != nil {
		return nil, err
	}
	if _, err := c.EncodeTLV(); err != nil {
		return nil, err
	}
	return c, nil
}

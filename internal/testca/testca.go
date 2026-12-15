// Package testca issues operational certificate chains for tests, like connectedhomeip's
// TestOnlyLocalCertificateAuthority: a fresh RCAC key and an optional ICAC per authority.
// Test helper only; nothing in the library imports it.
package testca

import (
	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// CA is a root, and optionally an intermediate, that issues NOCs.
type CA struct {
	RootKey, ICAKey *mcrypto.PrivateKey
	RCAC, ICAC      *cert.Cert // ICAC nil without an intermediate
	NotBefore       uint32     // Matter epoch seconds for every certificate issued
	NotAfter        uint32     // 0: no expiry
	serial          byte
}

// Default validity: 2020-10-15 to 2040-10-15, as the CHIP test certificates.
const (
	DefaultNotBefore = 656000000
	DefaultNotAfter  = 1286000000
)

// New makes a root with RCAC ID rcacID; withICAC adds an ICAC. fabricID, when not zero,
// goes into the CA subjects as well (spec 6.5.6.3 allows it).
func New(rcacID uint64, withICAC bool, fabricID uint64, notBefore, notAfter uint32) (*CA, error) {
	ca := &CA{NotBefore: notBefore, NotAfter: notAfter}
	var err error
	if ca.RootKey, err = mcrypto.GenerateKey(); err != nil {
		return nil, err
	}
	root := cert.DN{{Tag: cert.AttrMatterRCACID, Value: rcacID}}
	if fabricID != 0 {
		root = append(root, cert.Attr{Tag: cert.AttrMatterFabricID, Value: fabricID})
	}
	if ca.RCAC, err = cert.NewRCAC(ca.template(root, root), ca.RootKey); err != nil {
		return nil, err
	}
	if !withICAC {
		return ca, nil
	}
	if ca.ICAKey, err = mcrypto.GenerateKey(); err != nil {
		return nil, err
	}
	ica := cert.DN{{Tag: cert.AttrMatterICACID, Value: rcacID + 1}}
	if fabricID != 0 {
		ica = append(ica, cert.Attr{Tag: cert.AttrMatterFabricID, Value: fabricID})
	}
	ca.ICAC, err = cert.NewICAC(ca.template(ica, root), ca.ICAKey.PublicKey(), ca.RootKey)
	return ca, err
}

func (ca *CA) template(subject, issuer cert.DN) cert.Template {
	ca.serial++
	return cert.Template{SerialNumber: []byte{ca.serial}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		Subject: subject, Issuer: issuer}
}

// NOC issues a NOC for publicKey with the given identity.
func (ca *CA) NOC(fabricID, nodeID uint64, cats []uint32, publicKey []byte) (*cert.Cert, error) {
	subject := cert.DN{{Tag: cert.AttrMatterNodeID, Value: nodeID}, {Tag: cert.AttrMatterFabricID, Value: fabricID}}
	for _, c := range cats {
		subject = append(subject, cert.Attr{Tag: cert.AttrMatterNOCCAT, Value: uint64(c)})
	}
	if ca.ICAC != nil {
		return cert.NewNOC(ca.template(subject, ca.ICAC.Subject), publicKey, ca.ICAKey)
	}
	return cert.NewNOC(ca.template(subject, ca.RCAC.Subject), publicKey, ca.RootKey)
}

// Chain is a NOC chain in Matter TLV form with its operational key.
type Chain struct {
	RCAC, ICAC, NOC []byte // ICAC nil without an intermediate
	Key             *mcrypto.PrivateKey
}

// Issue makes a fresh operational key and its chain.
func (ca *CA) Issue(fabricID, nodeID uint64, cats ...uint32) (Chain, error) {
	key, err := mcrypto.GenerateKey()
	if err != nil {
		return Chain{}, err
	}
	noc, err := ca.NOC(fabricID, nodeID, cats, key.PublicKey())
	if err != nil {
		return Chain{}, err
	}
	ch := Chain{Key: key}
	if ch.RCAC, err = ca.RCAC.EncodeTLV(); err != nil {
		return Chain{}, err
	}
	if ca.ICAC != nil {
		if ch.ICAC, err = ca.ICAC.EncodeTLV(); err != nil {
			return Chain{}, err
		}
	}
	ch.NOC, err = noc.EncodeTLV()
	return ch, err
}

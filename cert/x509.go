package cert

import (
	"bytes"
	"fmt"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// EncodeDER returns the X.509 DER form whose signatureValue is the certificate's signature (spec 6.5.2).
func (c *Cert) EncodeDER() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	tbs, err := c.TBS()
	if err != nil {
		return nil, err
	}
	der := c.encodeDER(tbs)
	if len(der) > MaxDERSize {
		return nil, ErrTooLarge
	}
	return der, nil
}

func (c *Cert) encodeDER(tbs []byte) []byte {
	sig, err := mcrypto.SignatureToDER(c.Signature)
	if err != nil {
		return nil
	}
	return derElem(tagSequence, tbs, algECDSAWithSHA256, derElem(tagBitString, []byte{0}, sig))
}

// encodeTBS builds the TBSCertificate (RFC 5280 4.1) the way spec 6.5 maps each field.
func (c *Cert) encodeTBS() ([]byte, error) {
	var exts []byte
	for _, e := range c.Extensions {
		exts = append(exts, e.encodeDER()...)
	}
	return derElem(tagSequence,
		derElem(tagContext0, []byte{tagInteger, 1, 2}), // v3
		derElem(tagInteger, c.SerialNumber),
		algECDSAWithSHA256,
		c.Issuer.encodeDER(),
		derElem(tagSequence, encodeTimeDER(c.NotBefore, false), encodeTimeDER(c.NotAfter, true)),
		c.Subject.encodeDER(),
		append(append([]byte{}, spkiPrefix...), c.PublicKey...),
		derElem(tagContext3, derElem(tagSequence, exts)),
	), nil
}

// extension builds an Extension; critical is encoded only when true (DER DEFAULT FALSE).
func extension(oid []byte, critical bool, value []byte) []byte {
	if critical {
		return derElem(tagSequence, derElem(tagOID, oid), derBool(true), derElem(tagOctetString, value))
	}
	return derElem(tagSequence, derElem(tagOID, oid), derElem(tagOctetString, value))
}

func (e Extension) encodeDER() []byte {
	switch e.Kind {
	case ExtBasicConstraints:
		var v []byte
		if e.IsCA {
			v = derBool(true)
		}
		if e.PathLen >= 0 {
			v = append(v, derUint([]byte{byte(e.PathLen)})...)
		}
		return extension(oidBasicConstraints, true, derElem(tagSequence, v))
	case ExtKeyUsage:
		return extension(oidKeyUsage, true, keyUsageBits(e.KeyUsage))
	case ExtExtendedKeyUsage:
		var v []byte
		for _, p := range e.KeyPurposes {
			v = append(v, derElem(tagOID, append(append([]byte{}, oidKeyPurposeArc...), keyPurposeOIDs[p]))...)
		}
		return extension(oidExtKeyUsage, true, derElem(tagSequence, v))
	case ExtSubjectKeyID:
		return extension(oidSubjectKeyID, false, derElem(tagOctetString, e.KeyID))
	case ExtAuthorityKeyID:
		return extension(oidAuthorityKeyID, false, derElem(tagSequence, derElem(tagImplicit0, e.KeyID)))
	case ExtFuture:
		return e.Raw
	}
	return nil
}

// keyUsageBits encodes key usage as a minimal named-bit BIT STRING (X.690 11.2.2).
func keyUsageBits(ku KeyUsage) []byte {
	var data []byte
	for i := 0; i < 9; i++ {
		if ku&(1<<i) != 0 {
			for len(data) <= i/8 {
				data = append(data, 0)
			}
			data[i/8] |= 0x80 >> (i % 8)
		}
	}
	unused := 0
	if len(data) > 0 {
		last := data[len(data)-1]
		for last&(1<<unused) == 0 {
			unused++
		}
	}
	return derElem(tagBitString, append([]byte{byte(unused)}, data...))
}

func keyUsageFromBits(unused int, data []byte) (KeyUsage, bool) {
	if len(data) > 2 || (len(data) > 0 && data[len(data)-1] == 0) {
		return 0, false // not minimal
	}
	var ku KeyUsage
	for i := 0; i < len(data)*8-unused; i++ {
		if data[i/8]&(0x80>>(i%8)) != 0 {
			if i >= 9 {
				return 0, false
			}
			ku |= 1 << i
		}
	}
	return ku, true
}

func knownExtensionOID(oid []byte) bool {
	for _, k := range [][]byte{oidBasicConstraints, oidKeyUsage, oidExtKeyUsage, oidSubjectKeyID, oidAuthorityKeyID} {
		if bytes.Equal(oid, k) {
			return true
		}
	}
	return false
}

// parseFutureExtension checks a DER Extension and returns its OID and critical flag.
func parseFutureExtension(raw []byte) (oid []byte, critical bool, err error) {
	r := &derReader{raw}
	e, ok := r.sub(tagSequence)
	if !ok || !r.empty() {
		return nil, false, fmt.Errorf("%w: future extension", ErrInvalid)
	}
	oid, critical, _, err = readExtension(e)
	return oid, critical, err
}

// readExtension reads the fields of an Extension SEQUENCE.
func readExtension(e *derReader) (oid []byte, critical bool, value []byte, err error) {
	bad := fmt.Errorf("%w: extension", ErrInvalid)
	oid, ok := e.readOID()
	if !ok {
		return nil, false, nil, bad
	}
	if t, _ := e.peek(); t == tagBoolean {
		if critical, ok = e.readBool(); !ok || !critical {
			return nil, false, nil, bad // FALSE is the DEFAULT and must be omitted
		}
	}
	if value, ok = e.read(tagOctetString); !ok || !e.empty() {
		return nil, false, nil, bad
	}
	return oid, critical, value, nil
}

// ParseDER decodes an X.509 certificate that has a Matter TLV form (spec 6.5); certificates
// using anything outside spec 6.5 are rejected.
func ParseDER(der []byte) (*Cert, error) {
	if len(der) > MaxDERSize {
		return nil, ErrTooLarge
	}
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }
	top := &derReader{der}
	certSeq, ok := top.sub(tagSequence)
	if !ok || !top.empty() {
		return nil, bad("certificate")
	}
	tbsBody, tbs, ok := certSeq.readFull(tagSequence)
	if !ok {
		return nil, bad("tbsCertificate")
	}
	if _, alg, ok := certSeq.readFull(tagSequence); !ok || !bytes.Equal(alg, algECDSAWithSHA256) {
		return nil, bad("signatureAlgorithm")
	}
	unused, sigDER, ok := certSeq.readBitString()
	if !ok || unused != 0 || !certSeq.empty() {
		return nil, bad("signatureValue")
	}
	c := &Cert{}
	var err error
	if c.Signature, err = mcrypto.SignatureFromDER(sigDER); err != nil {
		return nil, bad("signature")
	}

	r := &derReader{tbsBody}
	if v, ok := r.read(tagContext0); !ok || !bytes.Equal(v, []byte{tagInteger, 1, 2}) {
		return nil, bad("version")
	}
	if c.SerialNumber, ok = r.readInteger(); !ok {
		return nil, bad("serialNumber")
	}
	c.SerialNumber = bytes.Clone(c.SerialNumber)
	if _, alg, ok := r.readFull(tagSequence); !ok || !bytes.Equal(alg, algECDSAWithSHA256) {
		return nil, bad("signature")
	}
	name, ok := r.read(tagSequence)
	if !ok {
		return nil, bad("issuer")
	}
	if c.Issuer, err = parseDNDER(name); err != nil {
		return nil, err
	}
	validity, ok := r.sub(tagSequence)
	if !ok {
		return nil, bad("validity")
	}
	if c.NotBefore, err = parseTimeDER(validity, false); err != nil {
		return nil, err
	}
	if c.NotAfter, err = parseTimeDER(validity, true); err != nil {
		return nil, err
	}
	if !validity.empty() {
		return nil, bad("validity")
	}
	if name, ok = r.read(tagSequence); !ok {
		return nil, bad("subject")
	}
	if c.Subject, err = parseDNDER(name); err != nil {
		return nil, err
	}
	_, spki, ok := r.readFull(tagSequence)
	if !ok || len(spki) != len(spkiPrefix)+mcrypto.PublicKeySize || !bytes.HasPrefix(spki, spkiPrefix) {
		return nil, bad("subjectPublicKeyInfo")
	}
	c.PublicKey = bytes.Clone(spki[len(spkiPrefix):])
	exts, ok := r.sub(tagContext3)
	if !ok || !r.empty() {
		return nil, bad("extensions")
	}
	list, ok := exts.sub(tagSequence)
	if !ok || !exts.empty() {
		return nil, bad("extensions")
	}
	for !list.empty() {
		body, full, ok := list.readFull(tagSequence)
		if !ok {
			return nil, bad("extension")
		}
		e, err := extensionFromDER(body, full)
		if err != nil {
			return nil, err
		}
		c.Extensions = append(c.Extensions, e)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	c.tbs = bytes.Clone(tbs)
	if t, err := c.encodeTBS(); err != nil || !bytes.Equal(t, tbs) {
		return nil, bad("not in the canonical Matter form")
	}
	if b, err := c.EncodeTLV(); err != nil || len(b) > MaxTLVSize {
		return nil, ErrTooLarge
	}
	return c, nil
}

func extensionFromDER(body, full []byte) (Extension, error) {
	e := Extension{PathLen: -1}
	oid, critical, value, err := readExtension(&derReader{body})
	if err != nil {
		return e, err
	}
	bad := func(what string) error { return fmt.Errorf("%w: %s extension", ErrInvalid, what) }
	v := &derReader{value}
	switch {
	case bytes.Equal(oid, oidBasicConstraints):
		e.Kind = ExtBasicConstraints
		s, ok := v.sub(tagSequence)
		if !ok || !v.empty() || !critical {
			return e, bad("basic constraints")
		}
		if t, _ := s.peek(); t == tagBoolean {
			if e.IsCA, ok = s.readBool(); !ok || !e.IsCA {
				return e, bad("basic constraints")
			}
		}
		if !s.empty() {
			if e.PathLen, ok = s.readSmallUint(0xff); !ok || !s.empty() {
				return e, bad("basic constraints")
			}
		}
	case bytes.Equal(oid, oidKeyUsage):
		e.Kind = ExtKeyUsage
		unused, data, ok := v.readBitString()
		if !ok || !v.empty() || !critical {
			return e, bad("key usage")
		}
		if e.KeyUsage, ok = keyUsageFromBits(unused, data); !ok {
			return e, bad("key usage")
		}
	case bytes.Equal(oid, oidExtKeyUsage):
		e.Kind = ExtExtendedKeyUsage
		s, ok := v.sub(tagSequence)
		if !ok || !v.empty() || !critical {
			return e, bad("extended key usage")
		}
		for !s.empty() {
			p, ok := s.readOID()
			if !ok || len(p) != len(oidKeyPurposeArc)+1 || !bytes.HasPrefix(p, oidKeyPurposeArc) {
				return e, bad("extended key usage")
			}
			kp := KeyPurpose(0)
			for i, last := range keyPurposeOIDs {
				if i > 0 && last == p[len(p)-1] {
					kp = KeyPurpose(i)
				}
			}
			if kp == 0 {
				return e, bad("extended key usage")
			}
			e.KeyPurposes = append(e.KeyPurposes, kp)
		}
	case bytes.Equal(oid, oidSubjectKeyID):
		e.Kind = ExtSubjectKeyID
		id, ok := v.read(tagOctetString)
		if !ok || !v.empty() || critical {
			return e, bad("subject key identifier")
		}
		e.KeyID = bytes.Clone(id)
	case bytes.Equal(oid, oidAuthorityKeyID):
		e.Kind = ExtAuthorityKeyID
		s, ok := v.sub(tagSequence)
		if !ok || !v.empty() || critical {
			return e, bad("authority key identifier")
		}
		id, ok := s.read(tagImplicit0)
		if !ok || !s.empty() {
			return e, bad("authority key identifier")
		}
		e.KeyID = bytes.Clone(id)
	default:
		e.Kind, e.Raw = ExtFuture, bytes.Clone(full)
	}
	return e, nil
}

// ConvertTLVToDER converts a Matter TLV certificate to X.509 DER.
func ConvertTLVToDER(b []byte) ([]byte, error) {
	c, err := ParseTLV(b)
	if err != nil {
		return nil, err
	}
	return c.EncodeDER()
}

// ConvertDERToTLV converts an X.509 DER certificate to the Matter TLV form.
func ConvertDERToTLV(der []byte) ([]byte, error) {
	c, err := ParseDER(der)
	if err != nil {
		return nil, err
	}
	return c.EncodeTLV()
}

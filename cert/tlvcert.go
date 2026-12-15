package cert

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// TLV tags of matter-certificate (spec 6.5.2).
const (
	tagSerialNum  = 1
	tagSigAlgo    = 2
	tagIssuer     = 3
	tagNotBefore  = 4
	tagNotAfter   = 5
	tagSubject    = 6
	tagPubKeyAlgo = 7
	tagCurveID    = 8
	tagPubKey     = 9
	tagExtensions = 10
	tagSignature  = 11

	tagIsCA    = 1
	tagPathLen = 2

	algoECDSAWithSHA256 = 1 // Table 86
	algoECPubKey        = 1 // Table 90
	curvePrime256v1     = 1 // Table 91
)

// ParseTLV decodes a Matter TLV certificate (spec 6.5) and checks its encoding rules.
// Rules that depend on the certificate type are checked by Validate*.
func ParseTLV(b []byte) (*Cert, error) {
	if len(b) > MaxTLVSize {
		return nil, ErrTooLarge
	}
	r := tlv.NewReader(b)
	c, err := decodeTLV(r)
	if err != nil {
		return nil, err
	}
	if err := r.Next(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the certificate", ErrInvalid)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	// One certificate, one TLV encoding: minimal widths, as CHIP's encoder writes them.
	if enc, err := c.EncodeTLV(); err != nil || !bytes.Equal(enc, b) {
		return nil, fmt.Errorf("%w: TLV not in its minimal form", ErrInvalid)
	}
	tbs, err := c.encodeTBS()
	if err != nil {
		return nil, err
	}
	c.tbs = tbs
	if len(c.encodeDER(tbs)) > MaxDERSize {
		return nil, ErrTooLarge
	}
	return c, nil
}

func decodeTLV(r *tlv.Reader) (*Cert, error) {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }
	if r.Next() != nil || r.Kind() != tlv.KindStruct || r.Tag() != tlv.Anonymous() || r.Enter() != nil {
		return nil, bad("not an anonymous structure")
	}
	c := &Cert{}
	// field reads the next member, which must carry the context tag n.
	field := func(n uint8, k tlv.Kind) bool {
		return r.Next() == nil && r.Tag() == tlv.Context(n) && r.Kind() == k
	}
	u := func(n uint8, maxValue uint64) (uint64, bool) {
		if !field(n, tlv.KindUint) {
			return 0, false
		}
		v, err := r.Uint()
		return v, err == nil && v <= maxValue
	}
	var ok bool
	if !field(tagSerialNum, tlv.KindBytes) {
		return nil, bad("serial-num")
	}
	c.SerialNumber = octets(r)
	if v, ok := u(tagSigAlgo, 0xff); !ok || v != algoECDSAWithSHA256 {
		return nil, bad("sig-algo")
	}
	if !field(tagIssuer, tlv.KindList) {
		return nil, bad("issuer")
	}
	dn, err := decodeDNTLV(r)
	if err != nil {
		return nil, err
	}
	c.Issuer = dn
	v, ok := u(tagNotBefore, 0xffffffff)
	if !ok {
		return nil, bad("not-before")
	}
	c.NotBefore = uint32(v)
	if v, ok = u(tagNotAfter, 0xffffffff); !ok {
		return nil, bad("not-after")
	}
	c.NotAfter = uint32(v)
	if !field(tagSubject, tlv.KindList) {
		return nil, bad("subject")
	}
	if c.Subject, err = decodeDNTLV(r); err != nil {
		return nil, err
	}
	if v, ok := u(tagPubKeyAlgo, 0xff); !ok || v != algoECPubKey {
		return nil, bad("pub-key-algo")
	}
	if v, ok := u(tagCurveID, 0xff); !ok || v != curvePrime256v1 {
		return nil, bad("ec-curve-id")
	}
	if !field(tagPubKey, tlv.KindBytes) {
		return nil, bad("ec-pub-key")
	}
	c.PublicKey = octets(r)
	if !field(tagExtensions, tlv.KindList) {
		return nil, bad("extensions")
	}
	if c.Extensions, err = decodeExtensionsTLV(r); err != nil {
		return nil, err
	}
	if !field(tagSignature, tlv.KindBytes) {
		return nil, bad("signature")
	}
	c.Signature = octets(r)
	if !errors.Is(r.Next(), io.EOF) || r.Exit() != nil {
		return nil, bad("unexpected element")
	}
	return c, nil
}

// octets copies the current octet string so the certificate does not alias the input.
func octets(r *tlv.Reader) []byte {
	b, _ := r.OctetString()
	return bytes.Clone(b)
}

func decodeDNTLV(r *tlv.Reader) (DN, error) {
	if r.Enter() != nil {
		return nil, ErrInvalid
	}
	var d DN
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		t := r.Tag()
		if err != nil || t.Kind != tlv.TagContext || t.Number > 0xff {
			return nil, fmt.Errorf("%w: DN attribute tag", ErrInvalid)
		}
		a := Attr{Tag: AttrTag(t.Number)}
		if a.IsMatter() {
			a.Value, err = r.Uint()
		} else {
			a.String, err = r.String()
		}
		if err != nil || !validAttr(a) {
			return nil, fmt.Errorf("%w: DN attribute %d", ErrInvalid, t.Number)
		}
		if d = append(d, a); len(d) > MaxRDNs {
			return nil, fmt.Errorf("%w: more than %d RDNs", ErrInvalid, MaxRDNs)
		}
	}
	if len(d) == 0 || r.Exit() != nil {
		return nil, fmt.Errorf("%w: empty DN", ErrInvalid)
	}
	return d, nil
}

func decodeExtensionsTLV(r *tlv.Reader) ([]Extension, error) {
	bad := func(what string) error { return fmt.Errorf("%w: extension %s", ErrInvalid, what) }
	if r.Enter() != nil {
		return nil, bad("list")
	}
	var exts []Extension
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		t := r.Tag()
		if err != nil || t.Kind != tlv.TagContext || t.Number < 1 || t.Number > uint32(ExtFuture) {
			return nil, bad("tag")
		}
		e := Extension{Kind: ExtensionKind(t.Number), PathLen: -1}
		switch e.Kind {
		case ExtBasicConstraints:
			if r.Kind() != tlv.KindStruct || r.Enter() != nil || r.Next() != nil || r.Tag() != tlv.Context(tagIsCA) {
				return nil, bad("basic constraints")
			}
			if e.IsCA, err = r.Bool(); err != nil {
				return nil, bad("is-ca")
			}
			err = r.Next()
			if err == nil {
				v, uerr := r.Uint()
				if r.Tag() != tlv.Context(tagPathLen) || uerr != nil || v > 0xff {
					return nil, bad("path-len-constraint")
				}
				e.PathLen = int(v)
				err = r.Next()
			}
			if !errors.Is(err, io.EOF) || r.Exit() != nil {
				return nil, bad("basic constraints")
			}
		case ExtKeyUsage:
			v, err := r.Uint()
			if err != nil || v > keyUsageDefined {
				return nil, bad("key usage")
			}
			e.KeyUsage = KeyUsage(v)
		case ExtExtendedKeyUsage:
			if r.Kind() != tlv.KindArray || r.Enter() != nil {
				return nil, bad("extended key usage")
			}
			for {
				err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				v, uerr := r.Uint()
				if err != nil || uerr != nil || v < uint64(ServerAuth) || v > uint64(OCSPSigning) {
					return nil, bad("key purpose")
				}
				e.KeyPurposes = append(e.KeyPurposes, KeyPurpose(v))
			}
			if len(e.KeyPurposes) == 0 || r.Exit() != nil {
				return nil, bad("extended key usage")
			}
		case ExtSubjectKeyID, ExtAuthorityKeyID:
			if r.Kind() != tlv.KindBytes {
				return nil, bad("key identifier")
			}
			e.KeyID = octets(r)
		case ExtFuture:
			if r.Kind() != tlv.KindBytes {
				return nil, bad("future")
			}
			e.Raw = octets(r)
		}
		exts = append(exts, e)
	}
	if r.Exit() != nil {
		return nil, bad("list")
	}
	return exts, nil
}

// check applies the type-independent rules shared by both encodings.
func (c *Cert) check() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }
	if len(c.SerialNumber) == 0 || len(c.SerialNumber) > MaxSerialSize || !minimalInteger(c.SerialNumber) ||
		c.SerialNumber[0]&0x80 != 0 {
		return bad("serial number")
	}
	if len(c.Issuer) == 0 || len(c.Subject) == 0 || len(c.Issuer) > MaxRDNs || len(c.Subject) > MaxRDNs {
		return bad("DN")
	}
	for _, a := range append(append(DN{}, c.Issuer...), c.Subject...) {
		if !validAttr(a) {
			return bad("DN attribute")
		}
	}
	if c.NotAfter != 0 && c.NotBefore > c.NotAfter {
		return bad("validity: not-before after not-after")
	}
	if mcrypto.ValidatePublicKey(c.PublicKey) != nil {
		return bad("public key")
	}
	if len(c.Signature) != mcrypto.SignatureSize {
		return bad("signature length")
	}
	if len(c.Extensions) == 0 {
		return bad("no extensions")
	}
	var seen [ExtFuture]bool
	var oids [][]byte
	for _, e := range c.Extensions {
		if e.Kind < ExtBasicConstraints || e.Kind > ExtFuture {
			return bad("extension kind")
		}
		if e.Kind != ExtFuture {
			if seen[e.Kind-1] {
				return bad("extension twice")
			}
			seen[e.Kind-1] = true
		}
		switch e.Kind {
		case ExtBasicConstraints:
			if e.PathLen > 0xff || (e.PathLen >= 0 && !e.IsCA) {
				return bad("path-len-constraint without is-ca")
			}
		case ExtKeyUsage:
			if e.KeyUsage&^keyUsageDefined != 0 {
				return bad("key usage")
			}
		case ExtExtendedKeyUsage:
			if len(e.KeyPurposes) == 0 {
				return bad("empty extended key usage")
			}
			for _, p := range e.KeyPurposes {
				if p < ServerAuth || p > OCSPSigning {
					return bad("key purpose")
				}
			}
		case ExtSubjectKeyID, ExtAuthorityKeyID:
			if len(e.KeyID) != KeyIDSize {
				return bad("key identifier length")
			}
		case ExtFuture:
			oid, _, err := parseFutureExtension(e.Raw)
			if err != nil {
				return err
			}
			if knownExtensionOID(oid) {
				return bad("future extension with a Matter extension OID")
			}
			for _, o := range oids {
				if string(o) == string(oid) {
					return bad("extension twice")
				}
			}
			oids = append(oids, oid)
		}
	}
	return nil
}

// EncodeTLV returns the Matter TLV form (spec 6.5.2).
func (c *Cert) EncodeTLV() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(tagSerialNum), c.SerialNumber)
	w.Uint(tlv.Context(tagSigAlgo), algoECDSAWithSHA256)
	encodeDNTLV(w, tagIssuer, c.Issuer)
	w.Uint(tlv.Context(tagNotBefore), uint64(c.NotBefore))
	w.Uint(tlv.Context(tagNotAfter), uint64(c.NotAfter))
	encodeDNTLV(w, tagSubject, c.Subject)
	w.Uint(tlv.Context(tagPubKeyAlgo), algoECPubKey)
	w.Uint(tlv.Context(tagCurveID), curvePrime256v1)
	w.OctetString(tlv.Context(tagPubKey), c.PublicKey)
	w.StartList(tlv.Context(tagExtensions))
	for _, e := range c.Extensions {
		t := tlv.Context(uint8(e.Kind))
		switch e.Kind {
		case ExtBasicConstraints:
			w.StartStruct(t)
			w.Bool(tlv.Context(tagIsCA), e.IsCA)
			if e.PathLen >= 0 {
				w.Uint(tlv.Context(tagPathLen), uint64(e.PathLen))
			}
			w.End()
		case ExtKeyUsage:
			w.Uint(t, uint64(e.KeyUsage))
		case ExtExtendedKeyUsage:
			w.StartArray(t)
			for _, p := range e.KeyPurposes {
				w.Uint(tlv.Anonymous(), uint64(p))
			}
			w.End()
		case ExtSubjectKeyID, ExtAuthorityKeyID:
			w.OctetString(t, e.KeyID)
		case ExtFuture:
			w.OctetString(t, e.Raw)
		}
	}
	w.End()
	w.OctetString(tlv.Context(tagSignature), c.Signature)
	w.End()
	b, err := w.Bytes()
	if err != nil {
		return nil, err
	}
	if len(b) > MaxTLVSize {
		return nil, ErrTooLarge
	}
	return b, nil
}

func encodeDNTLV(w *tlv.Writer, tag uint8, d DN) {
	w.StartList(tlv.Context(tag))
	for _, a := range d {
		if a.IsMatter() {
			w.Uint(tlv.Context(uint8(a.Tag)), a.Value)
		} else {
			w.String(tlv.Context(uint8(a.Tag)), a.String)
		}
	}
	w.End()
}

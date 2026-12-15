package cert

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// RespMax bounds NOCSR and attestation elements (spec 11.18.4.1).
const RespMax = 900

// NonceSize is the size of CSRNonce and AttestationNonce (spec 11.18.4.6, 11.18.4.8).
const NonceSize = 32

var oidOrganizationName = []byte{0x55, 0x04, 0x0a}

// NewCSR builds the PKCS #10 request of the NOCSR procedure (spec 6.4.6.1, RFC 2986), signed
// with the new operational key. The subject is O=CSR, as connectedhomeip's; the spec lets it be anything.
func NewCSR(key *mcrypto.PrivateKey) ([]byte, error) {
	subject := derElem(tagSequence, derElem(tagSet, derElem(tagSequence,
		derElem(tagOID, oidOrganizationName), derElem(tagUTF8String, []byte("CSR")))))
	info := derElem(tagSequence,
		[]byte{tagInteger, 1, 0}, // version 1
		subject,
		append(append([]byte{}, spkiPrefix...), key.PublicKey()...),
		[]byte{tagContext0, 0}, // no attributes
	)
	raw, err := key.Sign(info)
	if err != nil {
		return nil, err
	}
	sig, err := mcrypto.SignatureToDER(raw)
	if err != nil {
		return nil, err
	}
	return derElem(tagSequence, info, algECDSAWithSHA256, derElem(tagBitString, []byte{0}, sig)), nil
}

// algECDSAWithSHA256Null is the same identifier with explicit NULL parameters, which some
// generators emit (connectedhomeip's kGoodCsr, TestChipCryptoPAL.cpp:1990).
var algECDSAWithSHA256Null = derElem(tagSequence, derElem(tagOID, oidECDSAWithSHA256), []byte{tagNull, 0})

// ParseCSR checks a PKCS #10 request (P-256, ecdsa-with-SHA256, self-signature) and returns
// the requested public key (spec 6.4.6.1 step 2 of the validation).
func ParseCSR(der []byte) ([]byte, error) {
	bad := func(what string) error { return fmt.Errorf("%w: CSR %s", ErrInvalid, what) }
	if len(der) > RespMax {
		return nil, ErrTooLarge
	}
	top := &derReader{der}
	req, ok := top.sub(tagSequence)
	if !ok || !top.empty() {
		return nil, bad("structure")
	}
	body, info, ok := req.readFull(tagSequence)
	if !ok {
		return nil, bad("CertificationRequestInfo")
	}
	_, alg, ok := req.readFull(tagSequence)
	if !ok || (!bytes.Equal(alg, algECDSAWithSHA256) && !bytes.Equal(alg, algECDSAWithSHA256Null)) {
		return nil, bad("signature algorithm")
	}
	unused, sigDER, ok := req.readBitString()
	if !ok || unused != 0 || !req.empty() {
		return nil, bad("signature")
	}
	sig, err := mcrypto.SignatureFromDER(sigDER)
	if err != nil {
		return nil, bad("signature")
	}
	r := &derReader{body}
	if v, ok := r.readSmallUint(255); !ok || v != 0 {
		return nil, bad("version")
	}
	if _, ok := r.read(tagSequence); !ok {
		return nil, bad("subject")
	}
	_, spki, ok := r.readFull(tagSequence)
	if !ok || len(spki) != len(spkiPrefix)+mcrypto.PublicKeySize || !bytes.HasPrefix(spki, spkiPrefix) {
		return nil, bad("subjectPKInfo")
	}
	if _, ok := r.read(tagContext0); !ok || !r.empty() {
		return nil, bad("attributes")
	}
	pub := bytes.Clone(spki[len(spkiPrefix):])
	if !mcrypto.Verify(pub, info, sig) {
		return nil, ErrSignature
	}
	return pub, nil
}

// NOCSRElements is the nocsr-elements structure (spec 11.18.4.8).
type NOCSRElements struct {
	CSR      []byte
	CSRNonce []byte
	// VendorReserved holds the optional vendor_reserved1..3 fields; nil when absent.
	VendorReserved [3][]byte
}

// Encode returns the nocsr_elements_message.
func (e *NOCSRElements) Encode() ([]byte, error) {
	if len(e.CSRNonce) != NonceSize {
		return nil, ErrInvalid
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), e.CSR)
	w.OctetString(tlv.Context(2), e.CSRNonce)
	for i, v := range e.VendorReserved {
		if v != nil {
			w.OctetString(tlv.Context(uint8(3+i)), v)
		}
	}
	w.End()
	b, err := w.Bytes()
	if err == nil && len(b) > RespMax {
		return nil, ErrTooLarge
	}
	return b, err
}

// DecodeNOCSRElements decodes a nocsr_elements_message; reserved context tags are skipped.
func DecodeNOCSRElements(b []byte) (*NOCSRElements, error) {
	if len(b) > RespMax {
		return nil, ErrTooLarge
	}
	e := &NOCSRElements{}
	err := decodeElements(b, func(r *tlv.Reader, n uint32) error {
		var err error
		switch {
		case n == 1:
			e.CSR, err = r.OctetString()
		case n == 2:
			e.CSRNonce, err = r.OctetString()
		case n >= 3 && n <= 5:
			e.VendorReserved[n-3], err = r.OctetString()
			e.VendorReserved[n-3] = bytes.Clone(e.VendorReserved[n-3])
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if e.CSR == nil || len(e.CSRNonce) != NonceSize {
		return nil, fmt.Errorf("%w: nocsr-elements fields", ErrInvalid)
	}
	e.CSR, e.CSRNonce = bytes.Clone(e.CSR), bytes.Clone(e.CSRNonce)
	return e, nil
}

// decodeElements walks an anonymous structure in tag order and calls field for each context
// tag; profile tags (vendor fields) are skipped.
func decodeElements(b []byte, field func(r *tlv.Reader, n uint32) error) error {
	bad := fmt.Errorf("%w: elements structure", ErrInvalid)
	r := tlv.NewReader(b)
	if r.Next() != nil || r.Kind() != tlv.KindStruct || r.Tag() != tlv.Anonymous() || r.Enter() != nil {
		return bad
	}
	last := uint32(0)
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bad
		}
		t := r.Tag()
		if t.Kind != tlv.TagContext {
			continue
		}
		if t.Number <= last {
			return fmt.Errorf("%w: tag order", ErrInvalid)
		}
		last = t.Number
		if err := field(r, t.Number); err != nil {
			return fmt.Errorf("%w: field %d", ErrInvalid, t.Number)
		}
	}
	if r.Exit() != nil || !errors.Is(r.Next(), io.EOF) {
		return bad
	}
	return nil
}

// TBS returns elements || attestation challenge, the message the DAC key signs (spec 11.18.4.7, 11.18.4.9).
func TBS(elements, challenge []byte) []byte {
	return append(append([]byte{}, elements...), challenge...)
}

// VerifyNOCSR checks NOCSR Information on the commissioner side (spec 6.4.6.1 "Node Operational
// CSR Information Validation") and returns the operational public key from the CSR.
func VerifyNOCSR(elements, challenge, signature, dacPublicKey, csrNonce []byte) ([]byte, error) {
	if !mcrypto.Verify(dacPublicKey, TBS(elements, challenge), signature) {
		return nil, ErrSignature
	}
	e, err := DecodeNOCSRElements(elements)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(e.CSRNonce, csrNonce) {
		return nil, fmt.Errorf("%w: CSRNonce does not match", ErrInvalid)
	}
	return ParseCSR(e.CSR)
}

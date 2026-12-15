package mcrypto

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"math/big"
)

// PrivateKey is a P-256 key pair (spec 3.5.1) usable for Crypto_Sign and Crypto_ECDH.
type PrivateKey struct {
	sig *ecdsa.PrivateKey
	dh  *ecdh.PrivateKey
}

// GenerateKey is Crypto_GenerateKeyPair (spec 3.5.2, SEC 1 3.2.1): d uniform in [1, n-1]
// from crypto/rand.
func GenerateKey() (*PrivateKey, error) { return generateKey(rand.Reader) }

// generateKey draws d from r; only the vector tests pass a reader other than crypto/rand.
func generateKey(r io.Reader) (*PrivateKey, error) {
	d, err := randomScalar(r)
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(d)
}

// NewPrivateKey loads a raw 32-byte big-endian scalar; 0 and values >= n are rejected.
func NewPrivateKey(d []byte) (*PrivateKey, error) {
	if len(d) != GroupSize {
		return nil, ErrInvalid
	}
	sig, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, ErrInvalid
	}
	dh, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		return nil, ErrInvalid
	}
	return &PrivateKey{sig: sig, dh: dh}, nil
}

// Bytes returns the raw 32-byte scalar.
func (k *PrivateKey) Bytes() []byte {
	b, err := k.sig.Bytes()
	if err != nil {
		panic(err) // a P-256 key always encodes
	}
	return b
}

// PublicKey returns the 65-byte uncompressed SEC 1 public key.
func (k *PrivateKey) PublicKey() []byte { return k.dh.PublicKey().Bytes() }

// Sign is Crypto_Sign (spec 3.5.3.1): ECDSA P-256 over SHA-256(msg) with a random
// nonce from crypto/rand. The result is r || s, 64 bytes.
func (k *PrivateKey) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	der, err := ecdsa.SignASN1(rand.Reader, k.sig, h[:])
	if err != nil {
		return nil, err
	}
	return SignatureFromDER(der)
}

// SignDeterministic is Crypto_Sign with the nonce of RFC 6979 (the spec allows any
// SEC 1 nonce); the result is r || s.
func (k *PrivateKey) SignDeterministic(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	der, err := k.sig.Sign(nil, h[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return SignatureFromDER(der)
}

// Verify is Crypto_Verify (spec 3.5.3.2): pub is a 65-byte uncompressed point, sig is r || s.
// Like SEC 1, it accepts both (r, s) and (r, n-s): signature bytes are not unique and
// must not serve as identifiers (hash the signed message instead).
func Verify(pub, msg, sig []byte) bool {
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil || len(sig) != SignatureSize {
		return false
	}
	h := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:GroupSize])
	s := new(big.Int).SetBytes(sig[GroupSize:])
	return ecdsa.Verify(pk, h[:], r, s)
}

// ValidatePublicKey reports whether pub is a 65-byte uncompressed point on P-256 (not the identity).
func ValidatePublicKey(pub []byte) error {
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil {
		return ErrInvalid
	}
	return nil
}

// ECDH is Crypto_ECDH (spec 3.5.4): the x-coordinate of d * peer, 32 bytes.
func (k *PrivateKey) ECDH(peer []byte) ([]byte, error) {
	pub, err := ecdh.P256().NewPublicKey(peer)
	if err != nil {
		return nil, ErrInvalid
	}
	return k.dh.ECDH(pub)
}

// SignatureToDER converts r || s to the ASN.1 DER Ecdsa-Sig-Value of X9.62 (used by X.509 and CSRs).
func SignatureToDER(raw []byte) ([]byte, error) { return rawToDER(GroupSize, raw) }

// SignatureFromDER converts a DER Ecdsa-Sig-Value to r || s. Only strict DER is accepted.
func SignatureFromDER(der []byte) ([]byte, error) { return derToRaw(GroupSize, der) }

func rawToDER(feLen int, raw []byte) ([]byte, error) {
	if len(raw) != 2*feLen {
		return nil, ErrInvalid
	}
	body := appendDERInteger(nil, raw[:feLen])
	body = appendDERInteger(body, raw[feLen:])
	out := appendDERLength([]byte{0x30}, len(body))
	return append(out, body...), nil
}

// appendDERInteger encodes an unsigned big-endian integer as a minimal DER INTEGER.
func appendDERInteger(dst, v []byte) []byte {
	for len(v) > 1 && v[0] == 0 {
		v = v[1:]
	}
	if len(v) == 0 {
		v = []byte{0}
	}
	n := len(v)
	pad := v[0]&0x80 != 0
	if pad {
		n++
	}
	dst = appendDERLength(append(dst, 0x02), n)
	if pad {
		dst = append(dst, 0)
	}
	return append(dst, v...)
}

func appendDERLength(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n))
	case n <= 0xff:
		return append(dst, 0x81, byte(n))
	default:
		return append(dst, 0x82, byte(n>>8), byte(n))
	}
}

func derToRaw(feLen int, der []byte) ([]byte, error) {
	if len(der) < 2 || der[0] != 0x30 {
		return nil, ErrInvalid
	}
	n, rest, ok := readDERLength(der[1:])
	if !ok || n != len(rest) {
		return nil, ErrInvalid
	}
	out := make([]byte, 2*feLen)
	for i := range 2 {
		var v []byte
		v, rest, ok = readDERInteger(rest)
		if !ok || len(v) > feLen {
			return nil, ErrInvalid
		}
		copy(out[(i+1)*feLen-len(v):], v)
	}
	if len(rest) != 0 {
		return nil, ErrInvalid
	}
	return out, nil
}

// readDERLength reads a definite length in its shortest form (at most two length bytes).
func readDERLength(b []byte) (n int, rest []byte, ok bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	switch {
	case b[0] < 0x80:
		n, rest = int(b[0]), b[1:]
	case b[0] == 0x81 && len(b) >= 2 && b[1] >= 0x80:
		n, rest = int(b[1]), b[2:]
	case b[0] == 0x82 && len(b) >= 3 && b[1] != 0:
		n, rest = int(b[1])<<8|int(b[2]), b[3:]
	default:
		return 0, nil, false
	}
	if n > len(rest) {
		return 0, nil, false
	}
	return n, rest, true
}

// readDERInteger reads a non-negative minimal INTEGER and returns its magnitude without the sign byte.
func readDERInteger(b []byte) (v, rest []byte, ok bool) {
	if len(b) < 2 || b[0] != 0x02 {
		return nil, nil, false
	}
	n, rest, ok := readDERLength(b[1:])
	if !ok || n == 0 {
		return nil, nil, false
	}
	v, rest = rest[:n], rest[n:]
	if v[0]&0x80 != 0 {
		return nil, nil, false // negative
	}
	if len(v) > 1 && v[0] == 0 {
		if v[1]&0x80 == 0 {
			return nil, nil, false // not minimal
		}
		v = v[1:]
	}
	return v, rest, true
}

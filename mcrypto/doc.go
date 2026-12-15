// Package mcrypto implements the cryptographic primitives of the Matter Core
// Specification 1.6.1, chapter 3, on the Go standard library.
//
// It is the only package in the module that imports crypto/elliptic (for the
// SPAKE2+ point arithmetic); everything else asks mcrypto. All randomness comes
// from crypto/rand (Crypto_DRBG); only unexported functions take a reader, for the vector tests.
// CONFORMANCE.md lists the official test vectors each primitive passes.
package mcrypto

import "errors"

// Sizes from spec 3.3, 3.5.1, 3.6 and 3.7.
const (
	HashSize           = 32 // CRYPTO_HASH_LEN_BYTES
	GroupSize          = 32 // CRYPTO_GROUP_SIZE_BYTES
	PublicKeySize      = 65 // CRYPTO_PUBLIC_KEY_SIZE_BYTES, uncompressed SEC 1 point
	SignatureSize      = 64 // r || s
	SymmetricKeySize   = 16 // CRYPTO_SYMMETRIC_KEY_LENGTH_BYTES
	AEADMICSize        = 16 // CRYPTO_AEAD_MIC_LENGTH_BYTES
	AEADNonceSize      = 13 // CRYPTO_AEAD_NONCE_LENGTH_BYTES
	PrivacyNonceSize   = 13 // CRYPTO_PRIVACY_NONCE_LENGTH_BYTES
	PBKDFIterationsMin = 1000
	PBKDFIterationsMax = 100000
)

var (
	// ErrAuth is returned when a tag, signature or key confirmation does not verify.
	ErrAuth = errors.New("mcrypto: authentication failed")
	// ErrInvalid is returned for malformed input: wrong lengths, bad encodings, points off the curve.
	ErrInvalid = errors.New("mcrypto: invalid input")
)

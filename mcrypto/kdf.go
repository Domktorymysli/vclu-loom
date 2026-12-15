package mcrypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"io"
)

// Hash is Crypto_Hash (spec 3.3): SHA-256.
func Hash(msg []byte) [HashSize]byte { return sha256.Sum256(msg) }

// HMAC is Crypto_HMAC (spec 3.4): HMAC-SHA256.
func HMAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// KDF is Crypto_KDF (spec 3.8): HKDF-SHA256 extract and expand. length is in
// bytes (the spec counts bits; it is always a multiple of 8).
func KDF(inputKey, salt, info []byte, length int) ([]byte, error) {
	if length <= 0 || length > 255*HashSize {
		return nil, ErrInvalid
	}
	return hkdf.Key(sha256.New, inputKey, salt, string(info), length)
}

// PBKDF is Crypto_PBKDF (spec 3.9): PBKDF2-HMAC-SHA256. length is in bytes.
// The salt is held to the 16..32 bytes of Crypto_PBKDFParameterSet, as the
// connectedhomeip implementation does; iterations are only required to be positive.
func PBKDF(input, salt []byte, iterations, length int) ([]byte, error) {
	if len(input) == 0 || len(salt) < 16 || len(salt) > 32 || iterations < 1 || length < 1 {
		return nil, ErrInvalid
	}
	return pbkdf2SHA256(input, salt, iterations, length)
}

func pbkdf2SHA256(input, salt []byte, iterations, length int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(input), salt, iterations, length)
}

// DRBG is Crypto_DRBG (spec 3.1): n random bytes from crypto/rand.
func DRBG(n int) ([]byte, error) { return drbg(rand.Reader, n) }

// drbg reads from r (nil means crypto/rand); only the vector tests pass another reader.
func drbg(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(reader(r), b); err != nil {
		return nil, err
	}
	return b, nil
}

func reader(r io.Reader) io.Reader {
	if r == nil {
		return rand.Reader
	}
	return r
}

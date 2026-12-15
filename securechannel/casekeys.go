package securechannel

import (
	"crypto/subtle"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// KDF info strings and AEAD nonces of 4.14.2.3 and 4.14.2.6.
var (
	infoS2K      = []byte("Sigma2")
	infoS3K      = []byte("Sigma3")
	infoS1RK     = []byte("Sigma1_Resume")
	infoS2RK     = []byte("Sigma2_Resume")
	nonceTBE2    = []byte("NCASE_Sigma2N")
	nonceTBE3    = []byte("NCASE_Sigma3N")
	nonceResume1 = []byte("NCASE_SigmaS1") // the spec's comment says SigmaR1; the bytes say S1
	nonceResume2 = []byte("NCASE_SigmaS2")
)

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// transcript is Crypto_Hash over the concatenated messages (4.14.2.6).
func transcript(msgs ...[]byte) []byte {
	h := mcrypto.Hash(concat(msgs...))
	return h[:]
}

// sigmaKey is a CRYPTO_SYMMETRIC_KEY_LENGTH_BITS Crypto_KDF output (S2K, S3K, S1RK, S2RK).
func sigmaKey(secret, salt, info []byte) ([]byte, error) {
	return mcrypto.KDF(secret, salt, info, mcrypto.SymmetricKeySize)
}

// sealWith encrypts plain with key and nonce, no AAD (TBEData2/3, 4.14.2.3).
func sealWith(key, nonce, plain []byte) ([]byte, error) {
	a, err := mcrypto.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nonce, plain, nil), nil
}

// openWith decrypts and verifies; any failure is ErrDecrypt.
func openWith(key, nonce, ct []byte) ([]byte, error) {
	a, err := mcrypto.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	p, err := a.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return p, nil
}

// resumeMIC is Resume1MIC or Resume2MIC: the AEAD tag of an empty message under S1RK or S2RK,
// salt initiatorRandom || resumptionID (4.14.2.3, 4.14.2.6).
func resumeMIC(secret, initiatorRandom, resumptionID, info, nonce []byte) ([]byte, error) {
	k, err := sigmaKey(secret, concat(initiatorRandom, resumptionID), info)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return sealWith(k, nonce, nil)
}

// checkResumeMIC verifies a resumption MIC in constant time.
func checkResumeMIC(mic, secret, initiatorRandom, resumptionID, info, nonce []byte) bool {
	want, err := resumeMIC(secret, initiatorRandom, resumptionID, info, nonce)
	return err == nil && subtle.ConstantTimeCompare(want, mic) == 1
}

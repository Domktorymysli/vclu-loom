package session

import (
	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// KDF info strings of spec 4.14.1.2 ("SessionKeys") and 4.14.2.6.6 ("SessionResumptionKeys").
var (
	infoSessionKeys    = []byte("SessionKeys")
	infoResumptionKeys = []byte("SessionResumptionKeys")
)

// Keys are the keys a session establishment produces (4.13.2.3).
type Keys struct {
	I2R                  []byte // initiator to responder
	R2I                  []byte // responder to initiator
	AttestationChallenge []byte
}

// DeriveKeys is I2RKey || R2IKey || AttestationChallenge = Crypto_KDF(secret,
// salt, info, 3 * 128 bits) of spec 4.14.1.2 (PASE: secret Ke, empty salt) and
// 4.14.2.6.6 (CASE); resumption selects the "SessionResumptionKeys" info.
func DeriveKeys(secret, salt []byte, resumption bool) (Keys, error) {
	info := infoSessionKeys
	if resumption {
		info = infoResumptionKeys
	}
	return deriveKeys(secret, salt, info)
}

func deriveKeys(secret, salt, info []byte) (Keys, error) {
	const n = mcrypto.SymmetricKeySize
	km, err := mcrypto.KDF(secret, salt, info, 3*n)
	if err != nil {
		return Keys{}, err
	}
	return Keys{I2R: km[:n:n], R2I: km[n : 2*n : 2*n], AttestationChallenge: km[2*n:]}, nil
}

// Wipe overwrites the key bytes with zeros.
func (k *Keys) Wipe() {
	wipe(k.I2R)
	wipe(k.R2I)
	wipe(k.AttestationChallenge)
}

func wipe(b []byte) { clear(b) }

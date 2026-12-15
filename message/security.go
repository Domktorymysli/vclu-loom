package message

import (
	"crypto/cipher"
	"encoding/binary"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// NonceSize is CRYPTO_AEAD_NONCE_LENGTH_BYTES.
const NonceSize = mcrypto.AEADNonceSize

// Nonce builds the AEAD nonce of 4.8.1.1 (Table 17): Security Flags, Message
// Counter and the nonce source node, little-endian. node is the node that
// applies the protection: the Source Node ID for group messages; for CASE the
// local node on Seal and the peer on Open; 0 (Unspecified Node ID) for PASE.
func Nonce(securityFlags byte, counter uint32, node uint64) [NonceSize]byte {
	var n [NonceSize]byte
	n[0] = securityFlags
	binary.LittleEndian.PutUint32(n[1:], counter)
	binary.LittleEndian.PutUint64(n[5:], node)
	return n
}

// Seal secures an outgoing message (4.8.2 steps 6-8): it appends the encoded
// header (the AAD) to dst, then the protocol message encrypted with a, then the MIC.
// A group message needs a Source Node ID (4.8.1.1).
func Seal(dst []byte, a cipher.AEAD, h *Header, nonceNode uint64, payload []byte) ([]byte, error) {
	if h.Unsecured() || (h.SessionType == GroupSession && !h.HasSource) {
		return dst, ErrMalformed
	}
	start := len(dst)
	dst, err := h.Append(dst)
	if err != nil {
		return dst[:start], err
	}
	nonce := Nonce(h.SecurityFlags(), h.MessageCounter, nonceNode)
	aad := dst[start:]
	return a.Seal(dst, nonce[:], payload, aad), nil
}

// Open checks and decrypts a received secured message (4.8.3) whose header h
// was decoded from msg[:hdrLen] (after Deobfuscate, if private). It appends the
// protocol message to dst. A group message without a Source Node ID is refused (4.8.1.1).
func Open(dst []byte, a cipher.AEAD, msg []byte, h *Header, hdrLen int, nonceNode uint64) ([]byte, error) {
	if h.Unsecured() || (h.SessionType == GroupSession && !h.HasSource) || hdrLen < fixedSize || hdrLen > len(msg) || len(msg)-hdrLen < h.MICSize() {
		return dst, ErrMalformed
	}
	nonce := Nonce(h.SecurityFlags(), h.MessageCounter, nonceNode)
	return a.Open(dst, nonce[:], msg[hdrLen:], msg[:hdrLen])
}

// PrivacyKey derives the Privacy Key from an Encryption Key (4.9.1).
func PrivacyKey(encryptionKey []byte) ([]byte, error) {
	if len(encryptionKey) != mcrypto.SymmetricKeySize {
		return nil, mcrypto.ErrInvalid
	}
	return mcrypto.KDF(encryptionKey, nil, []byte("PrivacyKey"), mcrypto.SymmetricKeySize)
}

// PrivacyNonce is the Session ID, big-endian, followed by MIC[5..15] (4.9.2).
func PrivacyNonce(sessionID uint16, mic []byte) [mcrypto.PrivacyNonceSize]byte {
	var n [mcrypto.PrivacyNonceSize]byte
	binary.BigEndian.PutUint16(n[:], sessionID)
	if len(mic) == mcrypto.AEADMICSize {
		copy(n[2:], mic[5:])
	}
	return n
}

// privacyRegion returns the obfuscated span of a secured message: Message
// Counter, Source and Destination (4.9.3 step 3.d).
func privacyRegion(msg []byte) (start, end int, err error) {
	if len(msg) < fixedSize || msg[0]>>versionShift != 0 {
		return 0, 0, ErrMalformed
	}
	end = fixedSize
	if msg[0]&flagS != 0 {
		end += nodeIDSize
	}
	switch msg[0] & dsizMask {
	case dsizNode:
		end += nodeIDSize
	case dsizGroup:
		end += groupIDSize
	case 3:
		return 0, 0, ErrMalformed
	}
	if msg[3]&secTypeMask > byte(GroupSession) || len(msg)-mcrypto.AEADMICSize < end {
		return 0, 0, ErrMalformed
	}
	return 4, end, nil
}

func privacyApply(key, msg []byte) error {
	start, end, err := privacyRegion(msg)
	if err != nil {
		return err
	}
	nonce := PrivacyNonce(binary.LittleEndian.Uint16(msg[1:]), msg[len(msg)-mcrypto.AEADMICSize:])
	out, err := mcrypto.PrivacyEncrypt(key, msg[start:end], nonce[:])
	if err != nil {
		return err
	}
	copy(msg[start:end], out)
	return nil
}

// Obfuscate applies privacy processing (4.9.3) in place to a secured message
// whose P flag is set; it does nothing when the flag is clear.
func Obfuscate(privacyKey, msg []byte) error {
	if len(msg) < fixedSize {
		return ErrMalformed
	}
	if msg[3]&secP == 0 {
		return nil
	}
	return privacyApply(privacyKey, msg)
}

// Deobfuscate returns a copy of a received message with privacy processing
// (4.9.4) undone, so the caller can try another Privacy Key on the original.
// A message without the P flag is copied unchanged.
func Deobfuscate(privacyKey, msg []byte) ([]byte, error) {
	if len(msg) < fixedSize {
		return nil, ErrMalformed
	}
	out := append([]byte(nil), msg...)
	if msg[3]&secP == 0 {
		return out, nil
	}
	if err := privacyApply(privacyKey, out); err != nil {
		return nil, err
	}
	return out, nil
}

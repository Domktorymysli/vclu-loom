package mcrypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"unsafe"
)

// NewAEAD returns Crypto_AEAD (spec 3.6): AES-128-CCM with a 16-byte MIC and a
// 13-byte nonce (q = 2). Seal is Crypto_AEAD_GenerateEncrypt, Open is
// Crypto_AEAD_DecryptVerify; the MIC is appended to the ciphertext.
func NewAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != SymmetricKeySize {
		return nil, ErrInvalid
	}
	b, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	return newCCM(b, AEADMICSize, AEADNonceSize)
}

// ccm is CCM per NIST SP 800-38C with the formatting and counter functions of its appendix A.
// Any tag and nonce size the standard allows, so the official vectors with other sizes run too.
type ccm struct {
	b         cipher.Block
	tagSize   int
	nonceSize int
}

func newCCM(b cipher.Block, tagSize, nonceSize int) (*ccm, error) {
	if b.BlockSize() != 16 || tagSize < 4 || tagSize > 16 || tagSize%2 != 0 || nonceSize < 7 || nonceSize > 13 {
		return nil, ErrInvalid
	}
	return &ccm{b: b, tagSize: tagSize, nonceSize: nonceSize}, nil
}

func (c *ccm) NonceSize() int { return c.nonceSize }
func (c *ccm) Overhead() int  { return c.tagSize }

// maxPayload is 2^(8q) - 1 with q = 15 - nonce size.
func (c *ccm) maxPayload() uint64 {
	q := 15 - c.nonceSize
	if q >= 8 {
		return ^uint64(0)
	}
	return 1<<(8*q) - 1
}

func (c *ccm) Seal(dst, nonce, plaintext, aad []byte) []byte {
	if len(nonce) != c.nonceSize {
		panic("mcrypto: incorrect nonce length given to CCM")
	}
	if uint64(len(plaintext)) > c.maxPayload() {
		panic("mcrypto: message too large for CCM")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+c.tagSize)
	if inexactOverlap(out, plaintext) {
		panic("mcrypto: invalid buffer overlap")
	}
	tag := c.tag(nonce, plaintext, aad)
	c.ctr(nonce, out[:len(plaintext)], plaintext)
	copy(out[len(plaintext):], tag[:c.tagSize])
	return ret
}

func (c *ccm) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != c.nonceSize || len(ciphertext) < c.tagSize {
		return nil, ErrInvalid
	}
	n := len(ciphertext) - c.tagSize
	if uint64(n) > c.maxPayload() {
		return nil, ErrInvalid
	}
	var received [16]byte
	copy(received[:], ciphertext[n:])
	ret, out := sliceForAppend(dst, n)
	if inexactOverlap(out, ciphertext) {
		panic("mcrypto: invalid buffer overlap")
	}
	c.ctr(nonce, out, ciphertext[:n])
	tag := c.tag(nonce, out, aad)
	if subtle.ConstantTimeCompare(tag[:c.tagSize], received[:c.tagSize]) != 1 {
		clear(out)
		return nil, ErrAuth
	}
	return ret, nil
}

// counterBlock is Ctr_i of SP 800-38C A.3: flags q-1, the nonce, i in q bytes.
func (c *ccm) counterBlock(nonce []byte, i byte) [16]byte {
	var blk [16]byte
	blk[0] = byte(14 - c.nonceSize)
	copy(blk[1:], nonce)
	blk[15] = i
	return blk
}

// ctr XORs src with the key stream starting at Ctr_1.
func (c *ccm) ctr(nonce, dst, src []byte) {
	if len(src) == 0 {
		return
	}
	ctr1 := c.counterBlock(nonce, 1)
	// Direct NewCTR: cipher.NewCTR refuses non-crypto/aes blocks under GODEBUG=fips140=only.
	if b, ok := c.b.(interface{ NewCTR([]byte) cipher.Stream }); ok {
		b.NewCTR(ctr1[:]).XORKeyStream(dst, src)
		return
	}
	cipher.NewCTR(c.b, ctr1[:]).XORKeyStream(dst, src)
}

// tag is the CBC-MAC of B_0..B_r (SP 800-38C A.2) masked with S_0.
func (c *ccm) tag(nonce, plaintext, aad []byte) [16]byte {
	q := 15 - c.nonceSize
	var b0 [16]byte
	b0[0] = byte((c.tagSize-2)/2)<<3 | byte(q-1)
	if len(aad) > 0 {
		b0[0] |= 0x40
	}
	copy(b0[1:], nonce)
	var qbuf [8]byte
	binary.BigEndian.PutUint64(qbuf[:], uint64(len(plaintext)))
	copy(b0[16-q:], qbuf[8-q:])

	m := cbcMAC{b: c.b}
	m.write(b0[:])
	if len(aad) > 0 {
		var hdr [10]byte
		a := uint64(len(aad))
		switch {
		case a < 0xff00:
			binary.BigEndian.PutUint16(hdr[:], uint16(a))
			m.write(hdr[:2])
		case a <= 0xffffffff:
			hdr[0], hdr[1] = 0xff, 0xfe
			binary.BigEndian.PutUint32(hdr[2:], uint32(a))
			m.write(hdr[:6])
		default:
			hdr[0], hdr[1] = 0xff, 0xff
			binary.BigEndian.PutUint64(hdr[2:], a)
			m.write(hdr[:10])
		}
		m.write(aad)
		m.pad()
	}
	m.write(plaintext)
	m.pad()

	ctr0 := c.counterBlock(nonce, 0)
	var s0 [16]byte
	c.b.Encrypt(s0[:], ctr0[:])
	subtle.XORBytes(m.x[:], m.x[:], s0[:])
	return m.x
}

type cbcMAC struct {
	b cipher.Block
	x [16]byte
	n int
}

func (m *cbcMAC) write(p []byte) {
	for len(p) > 0 {
		k := subtle.XORBytes(m.x[m.n:], m.x[m.n:], p)
		m.n += k
		p = p[k:]
		if m.n == 16 {
			m.b.Encrypt(m.x[:], m.x[:])
			m.n = 0
		}
	}
}

// pad ends the current block with zeros.
func (m *cbcMAC) pad() {
	if m.n > 0 {
		m.b.Encrypt(m.x[:], m.x[:])
		m.n = 0
	}
}

// PrivacyEncrypt is Crypto_Privacy_Encrypt (spec 3.7.1): AES-128-CTR with the
// counter blocks of SP 800-38C A.3 (q = 2), starting at Ctr_1.
func PrivacyEncrypt(key, msg, nonce []byte) ([]byte, error) {
	if len(key) != SymmetricKeySize || len(nonce) != PrivacyNonceSize || len(msg) > 0xffff {
		return nil, ErrInvalid
	}
	b, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	c := ccm{b: b, tagSize: AEADMICSize, nonceSize: PrivacyNonceSize}
	out := make([]byte, len(msg))
	c.ctr(nonce, out, msg)
	return out, nil
}

// PrivacyDecrypt is Crypto_Privacy_Decrypt (spec 3.7.2); CTR decryption is encryption.
func PrivacyDecrypt(key, ciphertext, nonce []byte) ([]byte, error) {
	return PrivacyEncrypt(key, ciphertext, nonce)
}

// sliceForAppend and inexactOverlap follow crypto/cipher (gcm.go) and crypto/internal/alias.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

//nolint:gosec // G103: pointer comparison only, as in crypto/internal/alias
func inexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	return uintptr(unsafe.Pointer(&x[0])) <= uintptr(unsafe.Pointer(&y[len(y)-1])) &&
		uintptr(unsafe.Pointer(&y[0])) <= uintptr(unsafe.Pointer(&x[len(x)-1]))
}

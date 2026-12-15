//go:build !arm

package mcrypto

import (
	"crypto/aes"
	"crypto/cipher"
)

// newBlock returns AES-128 for CCM and CTR. Off 32-bit ARM, crypto/aes.
func newBlock(key []byte) (cipher.Block, error) { return aes.NewCipher(key) }

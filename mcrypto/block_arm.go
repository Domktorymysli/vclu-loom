package mcrypto

import "crypto/cipher"

// newBlock returns the constant-time AES: crypto/aes on 32-bit ARM always uses lookup tables.
func newBlock(key []byte) (cipher.Block, error) { return newAESCT(key) }

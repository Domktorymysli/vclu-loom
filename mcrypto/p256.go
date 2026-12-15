package mcrypto

import (
	"crypto/elliptic"
	"encoding/binary"
	"io"
	"math/big"
	"math/bits"
)

// P-256 group arithmetic for SPAKE2+, which needs sums of arbitrary points that
// crypto/ecdh cannot do. crypto/elliptic's P256 is deprecated as an API but is backed
// by the constant-time nistec code; the big.Int conversions around it are not
// constant time (see CONFORMANCE.md). Only this file calls its methods.
var p256 = elliptic.P256()

// point is an affine point; (0, 0) is the identity, as in crypto/elliptic.
type point struct{ x, y *big.Int }

func (p point) isIdentity() bool { return p.x.Sign() == 0 && p.y.Sign() == 0 }

// decodePoint accepts only a 65-byte uncompressed point on the curve, which excludes the identity.
func decodePoint(b []byte) (point, error) {
	if ValidatePublicKey(b) != nil {
		return point{}, ErrInvalid
	}
	return point{new(big.Int).SetBytes(b[1 : 1+GroupSize]), new(big.Int).SetBytes(b[1+GroupSize:])}, nil
}

func decodeCompressed(b []byte) (point, error) {
	x, y := elliptic.UnmarshalCompressed(p256, b)
	if x == nil {
		return point{}, ErrInvalid
	}
	return point{x, y}, nil
}

// encode returns the uncompressed SEC 1 form; the identity has none.
func (p point) encode() ([]byte, error) {
	if p.isIdentity() {
		return nil, ErrInvalid
	}
	out := make([]byte, PublicKeySize)
	out[0] = 4
	p.x.FillBytes(out[1 : 1+GroupSize])
	p.y.FillBytes(out[1+GroupSize:])
	return out, nil
}

// neg returns -p; only used on the public constants M and N.
func (p point) neg() point {
	if p.isIdentity() {
		return p
	}
	return point{p.x, new(big.Int).Sub(p256.Params().P, p.y)}
}

// mul returns k*p for a 32-byte scalar k.
func (p point) mul(k []byte) point {
	x, y := p256.ScalarMult(p.x, p.y, k) //nolint:staticcheck // SPAKE2+ point arithmetic, docs/architecture.md section 4
	return point{x, y}
}

func baseMul(k []byte) point {
	x, y := p256.ScalarBaseMult(k) //nolint:staticcheck // SPAKE2+ point arithmetic, docs/architecture.md section 4
	return point{x, y}
}

func (p point) add(q point) point {
	x, y := p256.Add(p.x, p.y, q.x, q.y) //nolint:staticcheck // SPAKE2+ point arithmetic, docs/architecture.md section 4
	return point{x, y}
}

// mulAdd returns a*p + b*q.
func mulAdd(p point, a []byte, q point, b []byte) point { return p.mul(a).add(q.mul(b)) }

// n of P-256, least significant limb first.
var orderLimbs = [4]uint64{0xf3b9cac2fc632551, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000}

// scalar reduces a big-endian integer of any length mod n and returns it in 32 bytes.
// Constant time for a given input length: one bit at a time, r = 2r + bit, then
// r - n is kept when it does not borrow (or 2r + bit overflowed 256 bits).
func scalar(b []byte) []byte {
	var r [4]uint64
	for _, c := range b {
		for j := 7; j >= 0; j-- {
			top := r[3] >> 63
			r[3] = r[3]<<1 | r[2]>>63
			r[2] = r[2]<<1 | r[1]>>63
			r[1] = r[1]<<1 | r[0]>>63
			r[0] = r[0]<<1 | uint64(c>>j)&1
			d, borrow := subOrder(r)
			mask := -(top | (borrow ^ 1))
			for i := range r {
				r[i] = d[i]&mask | r[i]&^mask
			}
		}
	}
	out := make([]byte, GroupSize)
	for i, l := range r {
		binary.BigEndian.PutUint64(out[GroupSize-8*(i+1):], l)
	}
	return out
}

// subOrder returns r - n and the borrow (1 when r < n).
func subOrder(r [4]uint64) (d [4]uint64, borrow uint64) {
	for i := range r {
		d[i], borrow = bits.Sub64(r[i], orderLimbs[i], borrow)
	}
	return d, borrow
}

// isScalar reports whether a 32-byte k is in [1, n-1], in constant time.
func isScalar(k []byte) bool {
	var r [4]uint64
	var nonzero uint64
	for i := range r {
		r[i] = binary.BigEndian.Uint64(k[GroupSize-8*(i+1):])
		nonzero |= r[i]
	}
	_, borrow := subOrder(r)
	return borrow&((nonzero|-nonzero)>>63) == 1
}

// randomScalar draws a uniform scalar in [1, n-1] from r by rejection sampling.
func randomScalar(r io.Reader) ([]byte, error) {
	for range 64 {
		b, err := drbg(r, GroupSize)
		if err != nil {
			return nil, err
		}
		if isScalar(b) {
			return b, nil
		}
	}
	return nil, ErrInvalid // the reader is not random
}

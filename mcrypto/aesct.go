// Constant-time AES-128 encryption for CPUs without AES instructions, where
// crypto/aes falls back to lookup tables indexed by secret bytes.
//
// Port of BearSSL's bitsliced aes_ct64 (src/symcipher/aes_ct64.c and
// aes_ct64_enc.c, tag v0.6), encryption and AES-128 key schedule only:
//
// Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
//
// Permission is hereby granted, free of charge, to any person obtaining
// a copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so, subject to
// the following conditions:
//
// The above copyright notice and this permission notice shall be
// included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
// NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
// ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
// CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Constant time: every function below uses only XOR, AND, OR, NOT, shifts and
// rotations by constant amounts, and 64-bit subtraction (skeyExpand); there is no
// branch, loop bound or index that depends on the key or the data. Checked by
// reading every line against that list; tests cannot show constant timing.
// On 32-bit CPUs Go splits the 64-bit operations into fixed instruction sequences.

package mcrypto

import (
	"crypto/cipher"
	"encoding/binary"
)

// aesCT is AES-128 with the round keys expanded for the bitsliced rounds (11 x 8 words).
type aesCT struct {
	sk [88]uint64
}

func newAESCT(key []byte) (*aesCT, error) {
	if len(key) != 16 {
		return nil, ErrInvalid
	}
	var comp [22]uint64
	aesCTKeySchedule(&comp, key)
	c := &aesCT{}
	aesCTSkeyExpand(&c.sk, &comp)
	clear(comp[:])
	return c, nil
}

func (c *aesCT) BlockSize() int { return 16 }

// Encrypt encrypts one block; four blocks share one bitsliced run in encrypt4.
func (c *aesCT) Encrypt(dst, src []byte) {
	if len(src) < 16 || len(dst) < 16 {
		panic("mcrypto: input not full block")
	}
	var w [4]uint32
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(src[4*i:])
	}
	var q [8]uint64
	q[0], q[4] = aesCTInterleaveIn(&w)
	aesCTOrtho(&q)
	aesCTEncrypt(&c.sk, &q)
	aesCTOrtho(&q)
	w = aesCTInterleaveOut(q[0], q[4])
	for i := range w {
		binary.LittleEndian.PutUint32(dst[4*i:], w[i])
	}
	clear(q[:])
	clear(w[:])
}

// encrypt4 encrypts four consecutive blocks of src (64 bytes) into dst.
func (c *aesCT) encrypt4(dst, src []byte) {
	var q [8]uint64
	for b := range 4 {
		var w [4]uint32
		for i := range w {
			w[i] = binary.LittleEndian.Uint32(src[16*b+4*i:])
		}
		q[b], q[b+4] = aesCTInterleaveIn(&w)
	}
	aesCTOrtho(&q)
	aesCTEncrypt(&c.sk, &q)
	aesCTOrtho(&q)
	for b := range 4 {
		w := aesCTInterleaveOut(q[b], q[b+4])
		for i := range w {
			binary.LittleEndian.PutUint32(dst[16*b+4*i:], w[i])
		}
	}
	clear(q[:])
}

// Decrypt is never needed: CCM and CTR only run the forward cipher.
func (c *aesCT) Decrypt(dst, src []byte) { panic("mcrypto: AES decryption not implemented") }

// NewCTR lets cipher.NewCTR use four blocks per bitsliced run.
func (c *aesCT) NewCTR(iv []byte) cipher.Stream {
	if len(iv) != 16 {
		panic("mcrypto: IV length must equal block size")
	}
	s := &aesCTStream{c: c}
	copy(s.ctr[:], iv)
	return s
}

// aesCTStream is CTR mode with a 128-bit big-endian counter, as cipher.NewCTR.
type aesCTStream struct {
	c   *aesCT
	ctr [16]byte
	ks  [64]byte
	n   int // unused bytes at the end of ks
}

func (s *aesCTStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("mcrypto: output smaller than input")
	}
	for len(src) > 0 {
		if s.n == 0 {
			var ctrs [64]byte
			for b := range 4 {
				copy(ctrs[16*b:], s.ctr[:])
				for i := 15; i >= 0; i-- { // counter value is public
					s.ctr[i]++
					if s.ctr[i] != 0 {
						break
					}
				}
			}
			s.c.encrypt4(s.ks[:], ctrs[:])
			s.n = 64
		}
		k := xorBytes(dst, src, s.ks[64-s.n:])
		s.n -= k
		dst, src = dst[k:], src[k:]
	}
	if s.n == 0 {
		clear(s.ks[:])
	}
}

func xorBytes(dst, a, b []byte) int {
	n := min(len(a), len(b))
	for i := range n {
		dst[i] = a[i] ^ b[i]
	}
	return n
}

// aesCTSbox is br_aes_ct64_bitslice_Sbox: the Boyar-Peralta circuit.
func aesCTSbox(q *[8]uint64) {
	x0, x1, x2, x3 := q[7], q[6], q[5], q[4]
	x4, x5, x6, x7 := q[3], q[2], q[1], q[0]

	// top linear transformation
	y14 := x3 ^ x5
	y13 := x0 ^ x6
	y9 := x0 ^ x3
	y8 := x0 ^ x5
	t0 := x1 ^ x2
	y1 := t0 ^ x7
	y4 := y1 ^ x3
	y12 := y13 ^ y14
	y2 := y1 ^ x0
	y5 := y1 ^ x6
	y3 := y5 ^ y8
	t1 := x4 ^ y12
	y15 := t1 ^ x5
	y20 := t1 ^ x1
	y6 := y15 ^ x7
	y10 := y15 ^ t0
	y11 := y20 ^ y9
	y7 := x7 ^ y11
	y17 := y10 ^ y11
	y19 := y10 ^ y8
	y16 := t0 ^ y11
	y21 := y13 ^ y16
	y18 := x0 ^ y16

	// non-linear section
	t2 := y12 & y15
	t3 := y3 & y6
	t4 := t3 ^ t2
	t5 := y4 & x7
	t6 := t5 ^ t2
	t7 := y13 & y16
	t8 := y5 & y1
	t9 := t8 ^ t7
	t10 := y2 & y7
	t11 := t10 ^ t7
	t12 := y9 & y11
	t13 := y14 & y17
	t14 := t13 ^ t12
	t15 := y8 & y10
	t16 := t15 ^ t12
	t17 := t4 ^ t14
	t18 := t6 ^ t16
	t19 := t9 ^ t14
	t20 := t11 ^ t16
	t21 := t17 ^ y20
	t22 := t18 ^ y19
	t23 := t19 ^ y21
	t24 := t20 ^ y18

	t25 := t21 ^ t22
	t26 := t21 & t23
	t27 := t24 ^ t26
	t28 := t25 & t27
	t29 := t28 ^ t22
	t30 := t23 ^ t24
	t31 := t22 ^ t26
	t32 := t31 & t30
	t33 := t32 ^ t24
	t34 := t23 ^ t33
	t35 := t27 ^ t33
	t36 := t24 & t35
	t37 := t36 ^ t34
	t38 := t27 ^ t36
	t39 := t29 & t38
	t40 := t25 ^ t39

	t41 := t40 ^ t37
	t42 := t29 ^ t33
	t43 := t29 ^ t40
	t44 := t33 ^ t37
	t45 := t42 ^ t41
	z0 := t44 & y15
	z1 := t37 & y6
	z2 := t33 & x7
	z3 := t43 & y16
	z4 := t40 & y1
	z5 := t29 & y7
	z6 := t42 & y11
	z7 := t45 & y17
	z8 := t41 & y10
	z9 := t44 & y12
	z10 := t37 & y3
	z11 := t33 & y4
	z12 := t43 & y13
	z13 := t40 & y5
	z14 := t29 & y2
	z15 := t42 & y9
	z16 := t45 & y14
	z17 := t41 & y8

	// bottom linear transformation
	t46 := z15 ^ z16
	t47 := z10 ^ z11
	t48 := z5 ^ z13
	t49 := z9 ^ z10
	t50 := z2 ^ z12
	t51 := z2 ^ z5
	t52 := z7 ^ z8
	t53 := z0 ^ z3
	t54 := z6 ^ z7
	t55 := z16 ^ z17
	t56 := z12 ^ t48
	t57 := t50 ^ t53
	t58 := z4 ^ t46
	t59 := z3 ^ t54
	t60 := t46 ^ t57
	t61 := z14 ^ t57
	t62 := t52 ^ t58
	t63 := t49 ^ t58
	t64 := z4 ^ t59
	t65 := t61 ^ t62
	t66 := z1 ^ t63
	s0 := t59 ^ t63
	s6 := t56 ^ ^t62
	s7 := t48 ^ ^t60
	t67 := t64 ^ t65
	s3 := t53 ^ t66
	s4 := t51 ^ t66
	s5 := t47 ^ t65
	s1 := t64 ^ ^s3
	s2 := t55 ^ ^t67

	q[7], q[6], q[5], q[4] = s0, s1, s2, s3
	q[3], q[2], q[1], q[0] = s4, s5, s6, s7
}

func swapN(cl, ch uint64, s uint, x, y *uint64) {
	a, b := *x, *y
	*x = (a & cl) | ((b & cl) << s)
	*y = ((a & ch) >> s) | (b & ch)
}

// aesCTOrtho is br_aes_ct64_ortho.
func aesCTOrtho(q *[8]uint64) {
	const (
		cl2, ch2 = 0x5555555555555555, 0xAAAAAAAAAAAAAAAA
		cl4, ch4 = 0x3333333333333333, 0xCCCCCCCCCCCCCCCC
		cl8, ch8 = 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0
	)
	swapN(cl2, ch2, 1, &q[0], &q[1])
	swapN(cl2, ch2, 1, &q[2], &q[3])
	swapN(cl2, ch2, 1, &q[4], &q[5])
	swapN(cl2, ch2, 1, &q[6], &q[7])

	swapN(cl4, ch4, 2, &q[0], &q[2])
	swapN(cl4, ch4, 2, &q[1], &q[3])
	swapN(cl4, ch4, 2, &q[4], &q[6])
	swapN(cl4, ch4, 2, &q[5], &q[7])

	swapN(cl8, ch8, 4, &q[0], &q[4])
	swapN(cl8, ch8, 4, &q[1], &q[5])
	swapN(cl8, ch8, 4, &q[2], &q[6])
	swapN(cl8, ch8, 4, &q[3], &q[7])
}

// aesCTInterleaveIn is br_aes_ct64_interleave_in.
func aesCTInterleaveIn(w *[4]uint32) (q0, q1 uint64) {
	x0, x1, x2, x3 := uint64(w[0]), uint64(w[1]), uint64(w[2]), uint64(w[3])
	x0 |= x0 << 16
	x1 |= x1 << 16
	x2 |= x2 << 16
	x3 |= x3 << 16
	x0 &= 0x0000FFFF0000FFFF
	x1 &= 0x0000FFFF0000FFFF
	x2 &= 0x0000FFFF0000FFFF
	x3 &= 0x0000FFFF0000FFFF
	x0 |= x0 << 8
	x1 |= x1 << 8
	x2 |= x2 << 8
	x3 |= x3 << 8
	x0 &= 0x00FF00FF00FF00FF
	x1 &= 0x00FF00FF00FF00FF
	x2 &= 0x00FF00FF00FF00FF
	x3 &= 0x00FF00FF00FF00FF
	return x0 | x2<<8, x1 | x3<<8
}

// aesCTInterleaveOut is br_aes_ct64_interleave_out.
func aesCTInterleaveOut(q0, q1 uint64) (w [4]uint32) {
	x0 := q0 & 0x00FF00FF00FF00FF
	x1 := q1 & 0x00FF00FF00FF00FF
	x2 := (q0 >> 8) & 0x00FF00FF00FF00FF
	x3 := (q1 >> 8) & 0x00FF00FF00FF00FF
	x0 |= x0 >> 8
	x1 |= x1 >> 8
	x2 |= x2 >> 8
	x3 |= x3 >> 8
	x0 &= 0x0000FFFF0000FFFF
	x1 &= 0x0000FFFF0000FFFF
	x2 &= 0x0000FFFF0000FFFF
	x3 &= 0x0000FFFF0000FFFF
	w[0] = uint32(x0) | uint32(x0>>16)
	w[1] = uint32(x1) | uint32(x1>>16)
	w[2] = uint32(x2) | uint32(x2>>16)
	w[3] = uint32(x3) | uint32(x3>>16)
	return w
}

var aesRcon = [10]uint32{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36}

func aesCTSubWord(x uint32) uint32 {
	var q [8]uint64
	q[0] = uint64(x)
	aesCTOrtho(&q)
	aesCTSbox(&q)
	aesCTOrtho(&q)
	r := uint32(q[0])
	clear(q[:])
	return r
}

// aesCTKeySchedule is br_aes_ct64_keysched for a 16-byte key (10 rounds).
func aesCTKeySchedule(comp *[22]uint64, key []byte) {
	const nk, nkf = 4, 44
	var skey [nkf]uint32
	for i := range nk {
		skey[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	tmp := skey[nk-1]
	for i, j, k := nk, 0, 0; i < nkf; i++ { // loop bounds are constants
		if j == 0 {
			tmp = tmp<<24 | tmp>>8
			tmp = aesCTSubWord(tmp) ^ aesRcon[k]
		}
		tmp ^= skey[i-nk]
		skey[i] = tmp
		if j++; j == nk {
			j = 0
			k++
		}
	}
	for i, j := 0, 0; i < nkf; i, j = i+4, j+2 {
		var q [8]uint64
		w := [4]uint32(skey[i : i+4])
		q[0], q[4] = aesCTInterleaveIn(&w)
		q[1], q[2], q[3] = q[0], q[0], q[0]
		q[5], q[6], q[7] = q[4], q[4], q[4]
		aesCTOrtho(&q)
		comp[j] = q[0]&0x1111111111111111 | q[1]&0x2222222222222222 |
			q[2]&0x4444444444444444 | q[3]&0x8888888888888888
		comp[j+1] = q[4]&0x1111111111111111 | q[5]&0x2222222222222222 |
			q[6]&0x4444444444444444 | q[7]&0x8888888888888888
	}
	clear(skey[:])
}

// aesCTSkeyExpand is br_aes_ct64_skey_expand.
func aesCTSkeyExpand(sk *[88]uint64, comp *[22]uint64) {
	for u, v := 0, 0; u < 22; u, v = u+1, v+4 {
		x0 := comp[u] & 0x1111111111111111
		x1 := (comp[u] & 0x2222222222222222) >> 1
		x2 := (comp[u] & 0x4444444444444444) >> 2
		x3 := (comp[u] & 0x8888888888888888) >> 3
		sk[v] = x0<<4 - x0
		sk[v+1] = x1<<4 - x1
		sk[v+2] = x2<<4 - x2
		sk[v+3] = x3<<4 - x3
	}
}

func aesCTAddRoundKey(q *[8]uint64, sk []uint64) {
	for i := range q {
		q[i] ^= sk[i]
	}
}

func aesCTShiftRows(q *[8]uint64) {
	for i, x := range q {
		q[i] = x&0x000000000000FFFF |
			(x&0x00000000FFF00000)>>4 |
			(x&0x00000000000F0000)<<12 |
			(x&0x0000FF0000000000)>>8 |
			(x&0x000000FF00000000)<<8 |
			(x&0xF000000000000000)>>12 |
			(x&0x0FFF000000000000)<<4
	}
}

func rotr32(x uint64) uint64 { return x<<32 | x>>32 }

func aesCTMixColumns(q *[8]uint64) {
	q0, q1, q2, q3, q4, q5, q6, q7 := q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]
	r0 := q0>>16 | q0<<48
	r1 := q1>>16 | q1<<48
	r2 := q2>>16 | q2<<48
	r3 := q3>>16 | q3<<48
	r4 := q4>>16 | q4<<48
	r5 := q5>>16 | q5<<48
	r6 := q6>>16 | q6<<48
	r7 := q7>>16 | q7<<48

	q[0] = q7 ^ r7 ^ r0 ^ rotr32(q0^r0)
	q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr32(q1^r1)
	q[2] = q1 ^ r1 ^ r2 ^ rotr32(q2^r2)
	q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr32(q3^r3)
	q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr32(q4^r4)
	q[5] = q4 ^ r4 ^ r5 ^ rotr32(q5^r5)
	q[6] = q5 ^ r5 ^ r6 ^ rotr32(q6^r6)
	q[7] = q6 ^ r6 ^ r7 ^ rotr32(q7^r7)
}

// aesCTEncrypt is br_aes_ct64_bitslice_encrypt with 10 rounds.
func aesCTEncrypt(sk *[88]uint64, q *[8]uint64) {
	aesCTAddRoundKey(q, sk[0:8])
	for u := 1; u < 10; u++ {
		aesCTSbox(q)
		aesCTShiftRows(q)
		aesCTMixColumns(q)
		aesCTAddRoundKey(q, sk[u*8:u*8+8])
	}
	aesCTSbox(q)
	aesCTShiftRows(q)
	aesCTAddRoundKey(q, sk[80:88])
}

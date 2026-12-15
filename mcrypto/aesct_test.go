package mcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"testing"
)

func mustAESCT(t testing.TB, key []byte) *aesCT {
	t.Helper()
	c, err := newAESCT(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// FIPS 197 Appendix B (cipher example) and, from the original 2001 edition, Appendix C.1.
func TestFIPS197AESCT(t *testing.T) {
	for _, v := range []struct{ name, key, in, out string }{
		{"B", "2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"},
		{"C.1", "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"},
	} {
		out := make([]byte, 16)
		mustAESCT(t, hx(v.key)).Encrypt(out, hx(v.in))
		if !bytes.Equal(out, hx(v.out)) {
			t.Errorf("FIPS 197 %s: %x", v.name, out)
		}
	}
}

// NIST SP 800-38A F.1.1 ECB-AES128.Encrypt and F.5.1 CTR-AES128.Encrypt.
func TestSP80038AAESCT(t *testing.T) {
	key := hx("2b7e151628aed2a6abf7158809cf4f3c")
	pt := hx("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51" +
		"30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710")
	ecb := hx("3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf" +
		"43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4")
	ctr := hx("874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff" +
		"5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee")
	c := mustAESCT(t, key)
	out := make([]byte, 64)
	for i := 0; i < 64; i += 16 {
		c.Encrypt(out[i:], pt[i:])
	}
	if !bytes.Equal(out, ecb) {
		t.Errorf("F.1.1 one block at a time: %x", out)
	}
	c.encrypt4(out, pt)
	if !bytes.Equal(out, ecb) {
		t.Errorf("F.1.1 four blocks at once: %x", out)
	}
	iv := hx("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	cipher.NewCTR(c, iv).XORKeyStream(out, pt)
	if !bytes.Equal(out, ctr) {
		t.Errorf("F.5.1: %x", out)
	}
	// odd chunk sizes through the 64-byte key stream buffer
	s := cipher.NewCTR(c, iv)
	for i, n := 0, 1; i < 64; i, n = i+n, n+2 {
		n = min(n, 64-i)
		s.XORKeyStream(out[i:i+n], pt[i:i+n])
	}
	if !bytes.Equal(out, ctr) {
		t.Errorf("F.5.1 in chunks: %x", out)
	}
}

// Differential test against crypto/aes: random keys and blocks, and CTR streams of
// random lengths with counters that carry across bytes.
func TestAESCTMatchesCryptoAES(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(3, 4))
	fill := func(b []byte) []byte {
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	for range 2000 {
		key := fill(make([]byte, 16))
		ref, _ := aes.NewCipher(key)
		c := mustAESCT(t, key)
		in := fill(make([]byte, 16))
		want, got := make([]byte, 16), make([]byte, 16)
		ref.Encrypt(want, in)
		c.Encrypt(got, in)
		if !bytes.Equal(got, want) {
			t.Fatalf("key %x block %x: %x, want %x", key, in, got, want)
		}
		iv := fill(make([]byte, 16))
		if rng.IntN(2) == 0 {
			copy(iv[12:], []byte{0xff, 0xff, 0xff, 0xfe}) // carries within a few blocks
		}
		msg := fill(make([]byte, rng.IntN(300)))
		want, got = make([]byte, len(msg)), make([]byte, len(msg))
		cipher.NewCTR(ref, iv).XORKeyStream(want, msg)
		cipher.NewCTR(c, iv).XORKeyStream(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("CTR key %x iv %x len %d differs", key, iv, len(msg))
		}
	}
	if _, err := newAESCT(make([]byte, 24)); err == nil {
		t.Error("24-byte key accepted")
	}
}

func FuzzAESCT(f *testing.F) {
	f.Add(make([]byte, 16), make([]byte, 16), make([]byte, 16), []byte("message"))
	f.Fuzz(func(t *testing.T, key, block, iv, msg []byte) {
		if len(key) != 16 || len(block) != 16 || len(iv) != 16 {
			return
		}
		ref, _ := aes.NewCipher(key)
		c := mustAESCT(t, key)
		want, got := make([]byte, 16), make([]byte, 16)
		ref.Encrypt(want, block)
		c.Encrypt(got, block)
		if !bytes.Equal(got, want) {
			t.Fatalf("block differs")
		}
		want, got = make([]byte, len(msg)), make([]byte, len(msg))
		cipher.NewCTR(ref, iv).XORKeyStream(want, msg)
		cipher.NewCTR(c, iv).XORKeyStream(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("CTR differs")
		}
	})
}

func BenchmarkAESBlock(b *testing.B) {
	key := make([]byte, 16)
	ref, _ := aes.NewCipher(key)
	ct := mustAESCT(b, key)
	for _, c := range []struct {
		name string
		blk  cipher.Block
	}{{"crypto-aes", ref}, {"constant-time", ct}} {
		b.Run(c.name, func(b *testing.B) {
			buf := make([]byte, 16)
			b.SetBytes(16)
			for b.Loop() {
				c.blk.Encrypt(buf, buf)
			}
		})
	}
}

// BenchmarkAESCCMSeal1K seals a 1 KiB message (CBC-MAC plus CTR) with each cipher.
func BenchmarkAESCCMSeal1K(b *testing.B) {
	key := make([]byte, 16)
	ref, _ := aes.NewCipher(key)
	ct := mustAESCT(b, key)
	for _, c := range []struct {
		name string
		blk  cipher.Block
	}{{"crypto-aes", ref}, {"constant-time", ct}} {
		b.Run(c.name, func(b *testing.B) {
			a, _ := newCCM(c.blk, AEADMICSize, AEADNonceSize)
			nonce, msg := make([]byte, 13), make([]byte, 1024)
			out := make([]byte, 0, 1024+16)
			b.SetBytes(1024)
			for b.Loop() {
				a.Seal(out[:0], nonce, msg, nil)
			}
		})
	}
}

// The official CCM vectors again, through the constant-time AES.
func TestOfficialVectorsAESCT(t *testing.T) {
	prev := testBlock
	testBlock = func(key []byte) (cipher.Block, error) { return newAESCT(key) }
	defer func() { testBlock = prev }()
	t.Run("CHIPAESCCM", TestCHIPAESCCM)
	t.Run("CHIPAESCCMUnlisted", TestCHIPAESCCMUnlisted)
	t.Run("RFC3610", TestRFC3610)
	t.Run("SP80038C", TestSP80038C)
}

// Under GODEBUG=fips140=only cipher.NewCTR refuses blocks other than crypto/aes;
// CCM over the constant-time AES must not go through it.
func TestAESCTFIPSOnly(t *testing.T) {
	if os.Getenv("LOOM_FIPS_CHILD") == "1" {
		key := make([]byte, 16)
		c, _ := newAESCT(key)
		a, _ := newCCM(c, AEADMICSize, AEADNonceSize)
		ct := a.Seal(nil, make([]byte, 13), []byte("hello"), nil)
		if _, err := a.Open(nil, make([]byte, 13), ct, nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestAESCTFIPSOnly$")
	cmd.Env = append(os.Environ(), "LOOM_FIPS_CHILD=1", "GODEBUG=fips140=only")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

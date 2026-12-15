package mcrypto

import (
	"bytes"
	"testing"
)

// Fuzz targets for everything that parses input from the network.

func FuzzSignatureFromDER(f *testing.F) {
	f.Add(hx("3006020101020102"))
	f.Add(hx("3045022100ac9e4e2f9f3cc4c2b1f9e5c8a0f1b3d2e4c6a8b0d2f4e6c8a0b2d4f6e8c0a2b4022019c3f05e"))
	f.Add([]byte{0x30, 0x81, 0x80})
	f.Fuzz(func(t *testing.T, der []byte) {
		raw, err := SignatureFromDER(der)
		if err != nil {
			return
		}
		if len(raw) != SignatureSize {
			t.Fatalf("raw length %d", len(raw))
		}
		// strict DER has one encoding per value
		back, err := SignatureToDER(raw)
		if err != nil || !bytes.Equal(back, der) {
			t.Fatalf("accepted %x, re-encodes as %x (%v)", der, back, err)
		}
	})
}

func FuzzDecodePoint(f *testing.F) {
	g, _ := baseMul(scalar([]byte{1})).encode()
	f.Add(g)
	f.Add(hx(spakeMHex))
	f.Add(append([]byte{4}, make([]byte, 64)...))
	k, _ := NewPrivateKey(hx("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := decodePoint(b)
		if (err == nil) != (ValidatePublicKey(b) == nil) {
			t.Fatalf("decodePoint and ValidatePublicKey disagree on %x", b)
		}
		_, dhErr := k.ECDH(b)
		if (err == nil) != (dhErr == nil) {
			t.Fatalf("decodePoint and ECDH disagree on %x: %v", b, dhErr)
		}
		_ = Verify(b, b, make([]byte, SignatureSize))
		if err != nil {
			return
		}
		if out, err := p.encode(); err != nil || !bytes.Equal(out, b) {
			t.Fatalf("decoded %x, encodes as %x", b, out)
		}
	})
}

func FuzzAEADOpen(f *testing.F) {
	key := hx("d90e13180d00baadd20cf5ed4913d3ff")
	a, _ := NewAEAD(key)
	nonce := make([]byte, AEADNonceSize)
	f.Add(nonce, a.Seal(nil, nonce, []byte("payload"), []byte("aad")), []byte("aad"))
	f.Add(nonce, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, nonce, ct, aad []byte) {
		pt, err := a.Open(nil, nonce, ct, aad)
		if err != nil {
			if pt != nil {
				t.Fatal("plaintext returned with an error")
			}
			return
		}
		if again := a.Seal(nil, nonce, pt, aad); !bytes.Equal(again, ct) {
			t.Fatalf("opened %x, seals back as %x", ct, again)
		}
	})
}

func FuzzSPAKE2P(f *testing.F) {
	salt := []byte("SPAKE2P Key Salt")
	w0, w1, err := PAKEValues(20202021, salt, 1000)
	if err != nil {
		f.Fatal(err)
	}
	L, _ := ComputeL(w1)
	ctx := PAKEContext(nil, nil)
	p, _ := NewProver(ctx, w0, w1)
	pA, _ := p.PA()
	f.Add(pA, make([]byte, HashSize))
	f.Add([]byte{4}, []byte{})
	f.Fuzz(func(t *testing.T, pt, mac []byte) {
		v, _ := NewVerifier(ctx, w0, L)
		if _, _, err := v.respond(bytes.NewReader(bytes.Repeat([]byte{7}, GroupSize)), pt); err == nil {
			if _, err := v.Finish(mac); err == nil {
				t.Fatal("verifier accepted a forged cA")
			}
		}
		p, _ := NewProver(ctx, w0, w1)
		if _, err := p.pa(bytes.NewReader(bytes.Repeat([]byte{9}, GroupSize))); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.Finish(pt, mac); err == nil {
			t.Fatal("prover accepted a forged cB")
		}
	})
}

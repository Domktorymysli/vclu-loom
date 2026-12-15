package mcrypto

import (
	"bytes"
	"errors"
	"math/big"
	"testing"
)

// p256Order is n of P-256 (SEC 2 section 2.4.2).
var p256Order = hx("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")

func mustKey(t *testing.T, d []byte) *PrivateKey {
	t.Helper()
	k, err := NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// connectedhomeip ECDSA_det_test_vectors.h (RFC 6979 A.2.5 and r, s with a leading zero byte),
// run as TestP256_DeterministicECDSA_TestVectors (line 1666) and TestECDSA_ValidationTestVectors (line 1480).
func TestCHIPECDSADeterministic(t *testing.T) {
	f := loadC(t, "ECDSA_det_test_vectors.h")
	vs := f.vectors(t, "ecdsa_det_test_vectors")
	for _, v := range vs {
		k := mustKey(t, v.b("private_key"))
		pub := append([]byte{4}, append(v.b("public_key_x"), v.b("public_key_y")...)...)
		if !bytes.Equal(k.PublicKey(), pub) {
			t.Errorf("%s: public key = %x", v, k.PublicKey())
		}
		msg := v.b("message")
		want := append(v.b("r"), v.b("s")...)
		sig, err := k.SignDeterministic(msg)
		if err != nil || !bytes.Equal(sig, want) {
			t.Errorf("%s: SignDeterministic = %x, %v\nwant %x", v, sig, err, want)
		}
		if !Verify(pub, msg, want) {
			t.Errorf("%s: Verify rejected the vector", v)
		}
		if Verify(pub, msg, flip(want, SignatureSize-1)) {
			t.Errorf("%s: Verify accepted a flipped s", v)
		}
		if Verify(pub, append(msg, 0), want) {
			t.Errorf("%s: Verify accepted another message", v)
		}
		// randomized signatures verify too
		rs, err := k.Sign(msg)
		if err != nil || !Verify(pub, msg, rs) {
			t.Errorf("%s: Sign/Verify round trip failed: %v", v, err)
		}
	}
	if len(vs) != 7 {
		t.Errorf("%d vectors, want 7", len(vs))
	}
}

// TestChipCryptoPAL.cpp TestECDSA_ValidationFailsSignatureOutOfRange (line 1507): r or s of 0 or n.
func TestCHIPECDSAOutOfRange(t *testing.T) {
	f := loadC(t, "ECDSA_det_test_vectors.h")
	v := f.vectors(t, "ecdsa_det_test_vectors")[0]
	pub := append([]byte{4}, append(v.b("public_key_x"), v.b("public_key_y")...)...)
	zero := make([]byte, GroupSize)
	r, s := v.b("r"), v.b("s")
	for i, c := range [][2][]byte{{zero, zero}, {zero, s}, {r, zero}, {p256Order, s}, {r, p256Order}} {
		sig := append(append([]byte(nil), c[0]...), c[1]...)
		if Verify(pub, v.b("message"), sig) {
			t.Errorf("case %d: Verify accepted r or s out of range", i)
		}
		// both ends of the DER conversion: a zero integer and the longest encoding
		der, err := SignatureToDER(sig)
		if err != nil {
			t.Fatal(err)
		}
		back, err := SignatureFromDER(der)
		if err != nil || !bytes.Equal(back, sig) {
			t.Errorf("case %d: DER round trip = %x, %v", i, back, err)
		}
	}
}

// TestChipCryptoPAL.cpp TestECDSA_ValidationFailsPublicKeyNotOnCurve (line 1544): the generator with
// y + 1 and a signature that verifies on the curve holding that point.
func TestCHIPECDSAKeyNotOnCurve(t *testing.T) {
	pub := hx("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f6")
	sig := hx("acad88ae185e90451fce816e5e800d45dee71f41ed0cf73b04fe1e092ceaf227300bd904a4c7e97de9cae5fc3d184e4965c0800e6af9abebdf5d5b1459d27569")
	if Verify(pub, nil, sig) {
		t.Error("Verify accepted a key off the curve")
	}
	if ValidatePublicKey(pub) == nil {
		t.Error("ValidatePublicKey accepted a key off the curve")
	}
}

// connectedhomeip P256_test_vectors.h (FIPS 186-4 KeyPair.rsp), used by
// TestP256_InitializeFromBitsOrReject (line 1878): d gives Q.
func TestCHIPP256KeyPair(t *testing.T) {
	f := loadC(t, "P256_test_vectors.h")
	vs := f.vectors(t, "p256_test_vectors")
	for _, v := range vs {
		k := mustKey(t, v.b("d"))
		want := append([]byte{4}, append(v.b("Qx"), v.b("Qy")...)...)
		if !bytes.Equal(k.PublicKey(), want) || !bytes.Equal(k.Bytes(), v.b("d")) {
			t.Errorf("%s: Q = %x", v, k.PublicKey())
		}
		sig, err := k.Sign([]byte("test message for ExpectSignAndVerify"))
		if err != nil || !Verify(want, []byte("test message for ExpectSignAndVerify"), sig) {
			t.Errorf("%s: sign and verify failed: %v", v, err)
		}
	}
	if len(vs) != 10 {
		t.Errorf("%d vectors, want 10", len(vs))
	}
	// the range of d: [1, n-1]
	nMinus1 := new(big.Int).Sub(new(big.Int).SetBytes(p256Order), big.NewInt(1)).FillBytes(make([]byte, 32))
	if _, err := NewPrivateKey(nMinus1); err != nil {
		t.Errorf("n-1 rejected: %v", err)
	}
	for name, d := range map[string][]byte{"0": make([]byte, 32), "n": p256Order, "ff..ff": bytes.Repeat([]byte{0xff}, 32), "31 bytes": nMinus1[1:]} {
		if _, err := NewPrivateKey(d); !errors.Is(err, ErrInvalid) {
			t.Errorf("d = %s: err = %v", name, err)
		}
	}
}

// connectedhomeip ECDH_P256_test_vectors.h, run as TestECDH_SampleInputVectors (line 1742),
// and TestECDH_RemotePublicKeyNotOnCurve (line 1764).
func TestCHIPECDH(t *testing.T) {
	f := loadC(t, "ECDH_P256_test_vectors.h")
	vs := f.vectors(t, "ecdh_test_vectors")
	for _, v := range vs {
		k := mustKey(t, v.b("local_pvt_key", "local_pvt_key_length"))
		if !bytes.Equal(k.PublicKey(), v.b("local_pub_key", "local_pub_key_length")) {
			t.Errorf("%s: public key = %x", v, k.PublicKey())
		}
		got, err := k.ECDH(v.b("remote_pub_key", "remote_pub_key_length"))
		if err != nil || !bytes.Equal(got, v.b("shared_secret", "shared_secret_length")) {
			t.Errorf("%s: ECDH = %x, %v", v, got, err)
		}
	}
	if len(vs) != 3 {
		t.Errorf("%d vectors, want 3", len(vs))
	}
	k := mustKey(t, vs[0].b("local_pvt_key", "local_pvt_key_length"))
	identity := make([]byte, PublicKeySize)
	identity[0] = 4 // (0, 0), the case of line 1764
	for name, pub := range map[string][]byte{
		"(0, 0)":     identity,
		"off curve":  flip(vs[0].b("remote_pub_key", "remote_pub_key_length"), 64),
		"compressed": hx(spakeMHex),
		"short":      vs[0].b("remote_pub_key", "remote_pub_key_length")[:64],
	} {
		if _, err := k.ECDH(pub); !errors.Is(err, ErrInvalid) {
			t.Errorf("ECDH with %s: err = %v", name, err)
		}
	}
}

// connectedhomeip DerSigConversion_test_vectors.h, run as TestAsn1Conversions (line 844),
// including the 64-byte field element cases; and RawIntegerToDer_test_vectors.h, run as
// TestRawIntegerToDerValidCases (line 885).
func TestCHIPDERSignature(t *testing.T) {
	f := loadC(t, "DerSigConversion_test_vectors.h")
	vs := f.vectors(t, "kDerSigConvTestVectors")
	for _, v := range vs {
		fe := int(v.n("fe_length_bytes"))
		der, raw := v.b("der_version", "der_version_length"), v.b("raw_version", "raw_version_length")
		if !bytes.Equal(raw, append(v.b("r")[:fe], v.b("s")[:fe]...)) {
			t.Fatalf("%s: raw is not r || s", v)
		}
		got, err := derToRaw(fe, der)
		if err != nil || !bytes.Equal(got, raw) {
			t.Errorf("%s: DER to raw = %x, %v", v, got, err)
		}
		got, err = rawToDER(fe, raw)
		if err != nil || !bytes.Equal(got, der) {
			t.Errorf("%s: raw to DER = %x, %v", v, got, err)
		}
	}
	if len(vs) != 5 {
		t.Errorf("%d vectors, want 5", len(vs))
	}

	f = loadC(t, "RawIntegerToDer_test_vectors.h")
	ivs := f.vectors(t, "kRawIntegerToDerVectors")
	for _, v := range ivs {
		want := v.b("expected", "expected_size")
		got := appendDERInteger(nil, v.b("candidate", "candidate_size"))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: INTEGER = %x, want %x", v, got, want)
		}
		if !bytes.Equal(got[2:], v.b("expected_without_tag", "expected_without_tag_size")) {
			t.Errorf("%s: value = %x", v, got[2:])
		}
	}
	if len(ivs) == 0 {
		t.Error("no RawIntegerToDer vectors")
	}
	t.Logf("%d signature and %d integer vectors", len(vs), len(ivs))
}

func TestDERSignatureNegative(t *testing.T) {
	good := hx("3006020101020102")
	if _, err := SignatureFromDER(good); err != nil {
		t.Fatalf("minimal signature rejected: %v", err)
	}
	for name, der := range map[string]string{
		"empty":           "",
		"not a sequence":  "3106020101020102",
		"long length":     "3007020101020102",
		"trailing byte":   "300602010102010200",
		"trailing inside": "30070201010201020a",
		"one integer":     "3003020101",
		"three integers":  "3009020101020102020103",
		"negative":        "3006020181020102",
		"padded":          "300702020001020102",
		"empty integer":   "30050200020102",
		"wrong tag":       "3006030101020102",
		"non-minimal len": "308106020101020102",
		"r over 32 bytes": "302702220100" + "00000000000000000000000000000000000000000000000000000000000000" + "020101",
		"indefinite":      "3080020101020102" + "0000",
		"length past end": "30060201010201",
	} {
		if _, err := SignatureFromDER(hx(der)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := SignatureToDER(make([]byte, 63)); !errors.Is(err, ErrInvalid) {
		t.Errorf("63-byte raw: err = %v", err)
	}
}

// Spec Appendix F.2 (Device Attestation Response), F.3 (Node Operational CSR Response) and
// F.5 (Vendor ID Verification): Crypto_Verify on the published signatures, and Crypto_Sign
// reproduced with the published fixed K where one is given.
func TestSpecSignatures(t *testing.T) {
	const (
		f2Priv = "38f3e0a1f145ba1bf3e44b552def65273d1d8e276aa314ac742eb128933ba64b"
		f2Pub  = "" +
			"04ce5cf8efb05d4eee790d0a71d5c011bb747240dba21458845d33e34b0af6651633063a804b2ff85dcab2019a0ab6f5" +
			"595775fe8d85fbd7a07c8e837da4d5a8b9"
		f2TBS = "" +
			"15310111013082010d06092a864886f70d010702a081ff3081fc020103310d300b060960864801650304020130690609" +
			"2a864886f70d010701a05c045a152400012501f2ff360205018005028018250334122c04135a494732303134325a4233" +
			"33303030322d3234240500240600250794262408002509f1ff250a0080360b1014785ce705b86b8f4e6fc793aa60cb43" +
			"ea696882d51818317d307b020103801462fa823359acfaa9963e1cfa140addf504f37160300b06096086480165030402" +
			"01300a06082a8648ce3d0403020447304502204ae9c9b7f8aa68610add84e41291fc8f4dc533fca29dc1fff2253c09cd" +
			"32f7750221009c0a5fdef9e008d1cc8bb7c3959cdb65c46125cb7295081e47b5c131e4d1f48c300220e0421b91c6fdcd" +
			"b40e2a4d2cf31db2b4e18b411b1d3ad4d12a9d90aa8e52fae22603fdc65b28d0f1ff3e0001001773616d706c655f7665" +
			"6e646f725f726573657276656431d0f1ff3e0003001876656e646f725f7265736572766564335f6578616d706c65187a" +
			"495305d07779a494dd39a0851b660d"
		f2K   = "c535833f47864fcbd8b5e32efba88435c0fb0c9fdb0f0034980a4184ccf0524d"
		f2Sig = "" +
			"7982535d24cfe14a71ab0424cf0bacf1e345487ed50f1ac0bc259eccfb39081ed7a752188d9f76f9063703eb240f9cd1" +
			"4b0a43e741fe60ef2a81635aea5b484d"
		f3TBS = "" +
			"153001dd3081da308181020100300e310c300a060355040a0c034353413059301306072a8648ce3d020106082a8648ce" +
			"3d030107034200045ca279e36682c2d46ce7d4cf8967846708b5b9f85b9cdafd8ca8852612cb0f0c7a71314ec8dc9c96" +
			"34ddeefee9f63f0e8bd7dacfc3b6a4532aadd89a9651cd6ea011300f06092a864886f70d01090e31023000300a06082a" +
			"8648ce3d040302034800304502200e675ee1b3bbfe152a174af535e22d55ce10c150cac01b3118de05e8fd9f10480221" +
			"00d88c57cc6e74f0e5488a26167a07fd6dbef1aaad721c580b6eae21be5e6d0c72300220814a4d4c1c4a8ebbeadb0ae2" +
			"82f991eb13ac5f9fce94309319aa94096c8cd4b830031773616d706c655f76656e646f725f7265736572766564313005" +
			"1876656e646f725f7265736572766564335f6578616d706c65187a495305d07779a494dd39a0851b660d"
		f3K   = "a9c0d7f2b51f51e375053dc70e53f54eb18659c7d2994794f68db508bb53055f"
		f3Sig = "" +
			"878e46cffa83c83296eb272ebc371c1fefee6d6954f3789fd3d227e16413d3d475a62fd012b919d9958bc73d7c63b3cc" +
			"1ef2b62c18e0cc102ed1ba4dac85feea"
		f5Priv = "9f5e4486a07d56f38e63bb276bef91aaddd89dceb1569826bc27ba47f79719ee"
		f5Pub  = "" +
			"049ec0a36cb93c013579f29ed3604ea98e14409936c5597a5014d96e1d7788cb5519f8d8806fe89640f8a8759d4d359b" +
			"7830d44aa244e7b871dc713bb55912167d"
		f5TBS = "" +
			"210104d59f3eb0b9c216a46f040affdfd55817ca8a3dc921aa624da5168ba90766d73bf08e480cd0f5cc94653a92d777" +
			"19d9b004747d5f7da39dedb67ec54f7cbc6ade1122334455667788fff1fac0e7d0089473f15c2dfefe546fffa0b00a8b" +
			"b2"
		f5Sig = "" +
			"323284af7738f9b321d00bbf2bff942c8215c498dfddb1b66b34fbd7db318ad754829cd5ca1d9cf53beb2c93571af352" +
			"57eead6714f68e910f7bb7ac9a909a72"
	)
	for _, v := range []struct {
		name              string
		priv, pub, tbs, k string
		sig               string
	}{
		{"F.2", f2Priv, f2Pub, f2TBS, f2K, f2Sig},
		{"F.3", f2Priv, f2Pub, f3TBS, f3K, f3Sig}, // same example attestation key
		{"F.5", f5Priv, f5Pub, f5TBS, "", f5Sig},
	} {
		k := mustKey(t, hx(v.priv))
		if !bytes.Equal(k.PublicKey(), hx(v.pub)) {
			t.Errorf("%s: public key = %x", v.name, k.PublicKey())
		}
		if !Verify(hx(v.pub), hx(v.tbs), hx(v.sig)) {
			t.Errorf("%s: Verify rejected the published signature", v.name)
		}
		if Verify(hx(v.pub), flip(hx(v.tbs), 0), hx(v.sig)) {
			t.Errorf("%s: Verify accepted a changed message", v.name)
		}
		if v.k != "" {
			if got := signWithK(hx(v.priv), hx(v.tbs), hx(v.k)); !bytes.Equal(got, hx(v.sig)) {
				t.Errorf("%s: signature with fixed K = %x", v.name, got)
			}
		}
	}
}

// signWithK is ECDSA (SEC 1 4.1.3) with a given nonce, for the spec's fixed-K examples only.
func signWithK(d, msg, k []byte) []byte {
	n := new(big.Int).SetBytes(p256Order)
	h := Hash(msg)
	e := new(big.Int).SetBytes(h[:])
	r := new(big.Int).Mod(baseMul(k).x, n)
	s := new(big.Int).Mul(r, new(big.Int).SetBytes(d))
	s.Add(s, e).Mul(s, new(big.Int).ModInverse(new(big.Int).SetBytes(k), n)).Mod(s, n)
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func TestGenerateKey(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if ValidatePublicKey(k.PublicKey()) != nil {
		t.Error("generated public key is invalid")
	}
	// an injected DRBG decides the key; a value >= n is skipped
	d := hx("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
	k, err = generateKey(bytes.NewReader(append(append([]byte(nil), p256Order...), d...)))
	if err != nil || !bytes.Equal(k.Bytes(), d) {
		t.Errorf("GenerateKey from injected bytes = %v", err)
	}
	if _, err := generateKey(bytes.NewReader(make([]byte, 64*32))); err == nil {
		t.Error("GenerateKey accepted a reader of zeros")
	}
}

// Review #7: (r, n-s) verifies as well as (r, s), as SEC 1 allows; Verify's doc says so.
func TestVerifyAcceptsNegatedS(t *testing.T) {
	f := loadC(t, "ECDSA_det_test_vectors.h")
	v := f.vectors(t, "ecdsa_det_test_vectors")[0]
	pub := append([]byte{4}, append(v.b("public_key_x"), v.b("public_key_y")...)...)
	n := new(big.Int).SetBytes(p256Order)
	s := new(big.Int).Sub(n, new(big.Int).SetBytes(v.b("s")))
	if !Verify(pub, v.b("message"), append(v.b("r"), s.FillBytes(make([]byte, 32))...)) {
		t.Error("(r, n-s) rejected")
	}
}

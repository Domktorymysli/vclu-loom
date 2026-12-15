package mcrypto

import (
	"bytes"
	"errors"
	"testing"
	"testing/iotest"
)

// connectedhomeip HKDF_SHA256_test_vectors.h, run as TestChipCryptoPAL.cpp TestHKDF_SHA256 (line 1315).
func TestCHIPHKDF(t *testing.T) {
	f := loadC(t, "HKDF_SHA256_test_vectors.h")
	vs := f.vectors(t, "hkdf_sha256_test_vectors")
	for _, v := range vs {
		want := v.b("output_key_material", "output_key_material_length")
		got, err := KDF(v.b("initial_key_material", "initial_key_material_length"), v.b("salt", "salt_length"),
			v.b("info", "info_length"), len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: KDF = %x, %v\nwant %x", v, got, err, want)
		}
	}
	if len(vs) != 3 {
		t.Errorf("%d vectors, want 3", len(vs))
	}
}

// RFC 5869 appendix A.1-A.3 (the SHA-256 cases), PRK and OKM.
func TestRFC5869(t *testing.T) {
	for _, v := range []struct{ name, ikm, salt, info, prk, okm string }{
		{"A.1", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
			"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
		{"A.2",
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
			"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
			"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
			"06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
			"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
		{"A.3", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
			"19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
			"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
	} {
		// Crypto_KDF's extract step is HMAC(salt, IKM); an empty salt is HashLen zeros
		salt := hx(v.salt)
		if len(salt) == 0 {
			salt = make([]byte, HashSize)
		}
		if prk := HMAC(salt, hx(v.ikm)); !bytes.Equal(prk, hx(v.prk)) {
			t.Errorf("RFC 5869 %s: PRK = %x", v.name, prk)
		}
		okm, err := KDF(hx(v.ikm), hx(v.salt), hx(v.info), len(hx(v.okm)))
		if err != nil || !bytes.Equal(okm, hx(v.okm)) {
			t.Errorf("RFC 5869 %s: OKM = %x, %v", v.name, okm, err)
		}
	}
}

// connectedhomeip HMAC_SHA256_test_vectors.h (RFC 4231 section 4 and two CHIP cases), run as
// TestHMAC_SHA256_RawKey (line 1239) and TestHMAC_SHA256_KeyHandle (line 1283); and
// SPAKE2P_HMAC_test_vectors.h, run as TestSPAKE2P_spake2p_Mac (line 2278).
func TestCHIPHMAC(t *testing.T) {
	f := loadC(t, "HMAC_SHA256_test_vectors.h")
	vs := append(f.vectors(t, "hmac_sha256_test_vectors_raw_key"), f.vectors(t, "hmac_sha256_test_vectors_key_handle")...)
	for _, v := range vs {
		if got := HMAC(v.b("key", "key_length"), v.b("message", "message_length")); !bytes.Equal(got, v.b("output_hash", "output_hash_length")) {
			t.Errorf("%s: HMAC = %x", v, got)
		}
	}
	sf := loadC(t, "SPAKE2P_HMAC_test_vectors.h")
	svs := sf.vectors(t, "hmac_tvs")
	for _, v := range svs {
		if got := HMAC(v.b("key", "key_len"), v.b("input", "input_len")); !bytes.Equal(got, v.b("output", "output_len")) {
			t.Errorf("%s: HMAC = %x", v, got)
		}
	}
	if len(vs) != 7 || len(svs) != 5 {
		t.Errorf("%d and %d vectors, want 7 and 5", len(vs), len(svs))
	}
}

// connectedhomeip Hash_SHA256_test_vectors.h (NIST CAVP), run as TestHash_SHA256 (line 1094).
func TestCHIPHash(t *testing.T) {
	f := loadC(t, "Hash_SHA256_test_vectors.h")
	vs := f.vectors(t, "hash_sha256_test_vectors")
	for _, v := range vs {
		if got := Hash(v.b("data", "data_length")); !bytes.Equal(got[:], v.b("hash")) {
			t.Errorf("%s: Hash = %x", v, got)
		}
	}
	if len(vs) != 11 {
		t.Errorf("%d vectors, want 11", len(vs))
	}
}

// connectedhomeip PBKDF2_SHA256_test_vectors.h, run as TestPBKDF2_SHA256_TestVectors (line 1812).
// CHIP runs only the vectors with plen > 0; the others are checked too and fail as they should.
func TestCHIPPBKDF2(t *testing.T) {
	f := loadC(t, "PBKDF2_SHA256_test_vectors.h")
	vs := f.vectors(t, "pbkdf2_sha256_test_vectors")
	for _, v := range vs {
		if v.b("key") == nil {
			continue // tcId 10: a null output buffer, not expressible here
		}
		got, err := PBKDF(v.b("password", "plen"), v.b("salt", "slen"), int(v.n("iter")), int(v.n("key_len")))
		switch v.ident("result") {
		case "CHIP_NO_ERROR":
			if err != nil || !bytes.Equal(got, v.b("key", "key_len")) {
				t.Errorf("%s: PBKDF = %x, %v", v, got, err)
			}
		case "CHIP_ERROR_INVALID_ARGUMENT":
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: err = %v, want ErrInvalid", v, err)
			}
		default:
			t.Errorf("%s: unknown result %s", v, v.ident("result"))
		}
	}
	if len(vs) != 13 {
		t.Errorf("%d vectors, want 13", len(vs))
	}
}

// RFC 7914 section 11, PBKDF2-HMAC-SHA-256. Their 4-byte salts are below the 16 bytes
// PBKDF requires, so they run against the unrestricted function underneath.
func TestRFC7914PBKDF2(t *testing.T) {
	for _, v := range []struct {
		p, s string
		c    int
		dk   string
	}{
		{"passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
		{"Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"},
	} {
		got, err := pbkdf2SHA256([]byte(v.p), []byte(v.s), v.c, 64)
		if err != nil || !bytes.Equal(got, hx(v.dk)) {
			t.Errorf("RFC 7914 (%s, %s, %d) = %x, %v", v.p, v.s, v.c, got, err)
		}
	}
}

func TestKDFNegative(t *testing.T) {
	for _, n := range []int{0, -1, 255*HashSize + 1} {
		if _, err := KDF([]byte("k"), nil, nil, n); !errors.Is(err, ErrInvalid) {
			t.Errorf("KDF length %d: err = %v", n, err)
		}
	}
	salt := make([]byte, 16)
	for name, c := range map[string]struct {
		in, salt []byte
		iter, n  int
	}{
		"empty input": {nil, salt, 1, 32},
		"salt 15":     {[]byte("p"), salt[:15], 1, 32},
		"salt 33":     {[]byte("p"), make([]byte, 33), 1, 32},
		"0 iter":      {[]byte("p"), salt, 0, 32},
		"0 length":    {[]byte("p"), salt, 1, 0},
	} {
		if _, err := PBKDF(c.in, c.salt, c.iter, c.n); !errors.Is(err, ErrInvalid) {
			t.Errorf("PBKDF %s: err = %v", name, err)
		}
	}
}

func TestDRBG(t *testing.T) {
	b, err := DRBG(32)
	if err != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) {
		t.Fatalf("DRBG = %x, %v", b, err)
	}
	b, err = drbg(bytes.NewReader([]byte{1, 2, 3}), 3)
	if err != nil || !bytes.Equal(b, []byte{1, 2, 3}) {
		t.Errorf("injected DRBG = %x, %v", b, err)
	}
	if _, err := drbg(iotest.ErrReader(errors.New("no entropy")), 1); err == nil {
		t.Error("DRBG hid a reader error")
	}
	if _, err := drbg(bytes.NewReader([]byte{1}), 2); err == nil {
		t.Error("DRBG accepted a short read")
	}
}

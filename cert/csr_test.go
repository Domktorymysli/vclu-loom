package cert

// CSR and NOCSR tests: TestChipCryptoPAL.cpp TestCSR_* (connectedhomeip src/crypto/tests, commit
// 3e201930b301, vendored in crypto-tests), TestDeviceAttestationCredentials.cpp
// TestDACVerifierExample_NocsrInformationVerification, and spec F.3.

import (
	"bytes"
	"errors"
	"testing"
)

// TestChipCryptoPAL TestCSR_Verify, line 1948.
func TestCHIPCSRVerify(t *testing.T) {
	const test = 1948
	goodCsr, goodCsrSubjectPublicKey := vecAfter(t, "kGoodCsr", test), vecAfter(t, "kGoodCsrSubjectPublicKey", test)
	badTrailingGarbageCsr, badSignatureSignatureCsr := vecAfter(t, "kBadTrailingGarbageCsr", test), vecAfter(t, "kBadSignatureSignatureCsr", test)
	badTooBigCsr, tooSmallCsr, notSequenceCsr := vecAfter(t, "kBadTooBigCsr", test), vecAfter(t, "kTooSmallCsr", test), vecAfter(t, "kNotSequenceCsr", test)
	pub, err := ParseCSR(goodCsr)
	if err != nil || !bytes.Equal(pub, goodCsrSubjectPublicKey) {
		t.Fatalf("good CSR: %x %v", pub, err)
	}
	for name, b := range map[string][]byte{
		"trailing garbage": badTrailingGarbageCsr, "bad signature": badSignatureSignatureCsr,
		"too big": badTooBigCsr, "too small": tooSmallCsr, "not a sequence": notSequenceCsr,
	} {
		if _, err := ParseCSR(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseCSR(badSignatureSignatureCsr); !errors.Is(err, ErrSignature) {
		t.Errorf("bad signature: %v", err)
	}
}

// TestChipCryptoPAL TestCSR_GenDirect (line 2114) and TestCSR_GenByKeypair (line 2158).
func TestCHIPCSRGenerate(t *testing.T) {
	key := newKey(t)
	csr, err := NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseCSR(csr)
	if err != nil || !bytes.Equal(pub, key.PublicKey()) {
		t.Fatalf("%v", err)
	}
	csr[len(csr)-2]++
	csr[len(csr)-1]++
	if _, err := ParseCSR(csr); err == nil {
		t.Fatal("corrupted CSR accepted")
	}
}

// Spec F.3 (identical to the arrays of TestDeviceAttestationCredentials.cpp:831): NOCSR
// elements, nonce, challenge, DAC key, signature and the operational key in the CSR.
var (
	specF3Elements = hx(`
		15 30 01 dd 30 81 da 30 81 81 02 01 00 30 0e 31 0c 30 0a 06 03 55 04 0a 0c 03 43 53 41 30 59 30
		13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 04 5c a2 79 e3 66 82 c2 d4
		6c e7 d4 cf 89 67 84 67 08 b5 b9 f8 5b 9c da fd 8c a8 85 26 12 cb 0f 0c 7a 71 31 4e c8 dc 9c 96
		34 dd ee fe e9 f6 3f 0e 8b d7 da cf c3 b6 a4 53 2a ad d8 9a 96 51 cd 6e a0 11 30 0f 06 09 2a 86
		48 86 f7 0d 01 09 0e 31 02 30 00 30 0a 06 08 2a 86 48 ce 3d 04 03 02 03 48 00 30 45 02 20 0e 67
		5e e1 b3 bb fe 15 2a 17 4a f5 35 e2 2d 55 ce 10 c1 50 ca c0 1b 31 18 de 05 e8 fd 9f 10 48 02 21
		00 d8 8c 57 cc 6e 74 f0 e5 48 8a 26 16 7a 07 fd 6d be f1 aa ad 72 1c 58 0b 6e ae 21 be 5e 6d 0c
		72 30 02 20 81 4a 4d 4c 1c 4a 8e bb ea db 0a e2 82 f9 91 eb 13 ac 5f 9f ce 94 30 93 19 aa 94 09
		6c 8c d4 b8 30 03 17 73 61 6d 70 6c 65 5f 76 65 6e 64 6f 72 5f 72 65 73 65 72 76 65 64 31 30 05
		18 76 65 6e 64 6f 72 5f 72 65 73 65 72 76 65 64 33 5f 65 78 61 6d 70 6c 65 18`)
	specF3Nonce     = hx("814a4d4c1c4a8ebbeadb0ae282f991eb13ac5f9fce94309319aa94096c8cd4b8")
	specChallenge   = hx("7a495305d07779a494dd39a0851b660d")
	specDACPub      = hx("04ce5cf8efb05d4eee790d0a71d5c011bb747240dba21458845d33e34b0af6651633063a804b2ff85dcab2019a0ab6f5595775fe8d85fbd7a07c8e837da4d5a8b9")
	specF3Signature = hx("878e46cffa83c83296eb272ebc371c1fefee6d6954f3789fd3d227e16413d3d475a62fd012b919d9958bc73d7c63b3cc1ef2b62c18e0cc102ed1ba4dac85feea")
	specF3OpPub     = hx("045ca279e36682c2d46ce7d4cf8967846708b5b9f85b9cdafd8ca8852612cb0f0c7a71314ec8dc9c9634ddeefee9f63f0e8bd7dacfc3b6a4532aadd89a9651cd6e")
)

// TestDACVerifierExample_NocsrInformationVerification, TestDeviceAttestationCredentials.cpp:828.
func TestCHIPNocsrInformationVerification(t *testing.T) {
	const test = 828 // the arrays declared inside this test
	elements, challenge := vecAfter(t, "nocsrElementsTestVector", test), vecAfter(t, "attestationChallengeTestVector", test)
	sig, dac, nonce := vecAfter(t, "attestationSignatureTestVector", test), vecAfter(t, "attestationPublicKey", test), vecAfter(t, "csrNonceTestVector", test)
	for _, same := range []bool{bytes.Equal(elements, specF3Elements), bytes.Equal(challenge, specChallenge),
		bytes.Equal(sig, specF3Signature), bytes.Equal(dac, specDACPub), bytes.Equal(nonce, specF3Nonce)} {
		if !same {
			t.Fatal("CHIP vector differs from spec F.3")
		}
	}
	pub, err := VerifyNOCSR(elements, challenge, sig, dac, nonce)
	if err != nil || !bytes.Equal(pub, specF3OpPub) {
		t.Fatalf("%x %v", pub, err)
	}
	if _, err := VerifyNOCSR(elements, challenge, vecAfter(t, "wrongAttestationSignatureTestVector", test), dac, nonce); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong signature: %v", err)
	}
	if _, err := VerifyNOCSR(elements, challenge, sig, dac, make([]byte, 32)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong nonce: %v", err)
	}
}

// Spec 11.18.4.8 and F.3: the elements decode to the CSR, the nonce and vendor_reserved1 and 3,
// and encode back byte for byte.
func TestSpecNOCSRElements(t *testing.T) {
	e, err := DecodeNOCSRElements(specF3Elements)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.CSRNonce, specF3Nonce) || string(e.VendorReserved[0]) != "sample_vendor_reserved1" ||
		e.VendorReserved[1] != nil || string(e.VendorReserved[2]) != "vendor_reserved3_example" {
		t.Fatalf("%+v", e)
	}
	if b, err := e.Encode(); err != nil || !bytes.Equal(b, specF3Elements) {
		t.Fatalf("encode: %v", err)
	}
	if pub, err := ParseCSR(e.CSR); err != nil || !bytes.Equal(pub, specF3OpPub) {
		t.Fatalf("F.3 CSR: %v", err)
	}
	e.CSRNonce = e.CSRNonce[:31]
	if _, err := e.Encode(); err == nil {
		t.Fatal("31-byte nonce encoded")
	}
}

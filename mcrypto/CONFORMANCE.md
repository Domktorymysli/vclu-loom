# mcrypto conformance against official test vectors

Sources:

- Matter Core Specification 1.6.1, chapter 3 and Appendix F (numbers copied, sections cited).
- connectedhomeip at commit `3e201930b3019c69194a6cc46f3505584dffdde0`: the vector headers of
  `src/crypto/tests/` are vendored unchanged in `third_party/connectedhomeip/crypto-tests/` and
  read at test time, so a failure names the header, line and vector; cases inline in `.cpp`
  files are ported by hand with their line.
- RFC 3610 section 8, RFC 5869 appendix A, RFC 7914 section 11, NIST SP 800-38C appendix C.

Run them with `go test ./mcrypto -v`. Every official vector passes; none is skipped.

## Counts

| Primitive (spec) | Vectors | Source | Passing |
|---|---|---|---|
| Crypto_AEAD, AES-128-CCM (3.6) | `AES_CCM_128_test_vectors.h`, list `ccm_128_test_vectors` (TestAES_CCM_128Encrypt/DecryptTestVectors, lines 456, 506); 17 of them use the Matter sizes (13-byte nonce, 16-byte MIC) | connectedhomeip | 53 / 53 |
| | the two vectors defined there but not listed (`_test_vector_259`, `_266`, result `CHIP_ERROR_INTERNAL`): Open must fail | connectedhomeip | 2 / 2 |
| | Packet Vectors #1-#24 (13-byte nonce, q = 2, MIC 8 or 10) | RFC 3610 section 8 | 24 / 24 |
| | Examples C.1-C.4 (C.4: 64 KiB of associated data, the `0xfffe` length form) | SP 800-38C | 4 / 4 |
| | Check-In Tests 1-4 (nonce, ciphertext, MIC), Test 5 (must fail), Test 6 (decrypts) | spec F.4 | 6 / 6 |
| | invalid tag and nonce sizes (TestAES_CCM_128EncryptInvalidNonceLen 649, InvalidTagLen 678, DecryptInvalidNonceLen 707) | connectedhomeip | 3 / 3 |
| Crypto_Privacy, AES-CTR (3.7) | `theAesCtrTestVector` (TestChipCryptoPAL.cpp lines 313, 321), encrypt and decrypt | connectedhomeip | 2 / 2 |
| | the payload part of RFC 3610 #1-#24 (same counter blocks, Ctr_1 onwards) | RFC 3610 | 24 / 24 |
| Crypto_Hash (3.3) | `Hash_SHA256_test_vectors.h` (NIST CAVP) | connectedhomeip | 11 / 11 |
| Crypto_HMAC (3.4) | `HMAC_SHA256_test_vectors.h` raw key (RFC 4231) and key handle lists | connectedhomeip | 7 / 7 |
| | `SPAKE2P_HMAC_test_vectors.h` (TestSPAKE2P_spake2p_Mac, line 2278) | connectedhomeip | 5 / 5 |
| | PRK of A.1-A.3 (HKDF-Extract is HMAC) | RFC 5869 | 3 / 3 |
| | Check-In nonce = HMAC(key, counter)[0..12], Tests 1-4 | spec F.4 | 4 / 4 |
| Crypto_KDF, HKDF-SHA256 (3.8) | `HKDF_SHA256_test_vectors.h` | connectedhomeip | 3 / 3 |
| | OKM of A.1-A.3 | RFC 5869 | 3 / 3 |
| Crypto_PBKDF, PBKDF2-HMAC-SHA256 (3.9) | `PBKDF2_SHA256_test_vectors.h`: 5 valid, 7 invalid argument; tcId 10 (null output buffer) has no Go equivalent | connectedhomeip | 12 / 12 |
| | P="passwd"/S="salt", P="Password"/S="NaCl" c=80000 (through the unrestricted function, see below) | RFC 7914 section 11 | 2 / 2 |
| Crypto_GenerateKeyPair (3.5.2) | `P256_test_vectors.h` (FIPS 186-4 KeyPair.rsp): d gives Q; d in [1, n-1] | connectedhomeip | 10 / 10 |
| Crypto_Sign / Crypto_Verify (3.5.3) | `ECDSA_det_test_vectors.h` (RFC 6979 A.2.5 and r, s with a leading zero): RFC 6979 signature byte for byte, verify, tampered signature and message rejected | connectedhomeip | 7 / 7 |
| | r or s equal to 0 or n (TestECDSA_ValidationFailsSignatureOutOfRange, line 1507) | connectedhomeip | 5 / 5 |
| | public key off the curve (TestECDSA_ValidationFailsPublicKeyNotOnCurve, line 1544) | connectedhomeip | 1 / 1 |
| | attestation, NOCSR and VID verification signatures verified; F.2 and F.3 reproduced from their fixed K | spec F.2, F.3, F.5 | 3 / 3 verify, 2 / 2 sign |
| Signature format r \|\| s and DER | `DerSigConversion_test_vectors.h` both directions (incl. 64-byte field elements) | connectedhomeip | 5 / 5 |
| | `RawIntegerToDer_test_vectors.h`, with and without tag | connectedhomeip | 7 / 7 |
| Crypto_ECDH (3.5.4) | `ECDH_P256_test_vectors.h` | connectedhomeip | 3 / 3 |
| | remote key (0, 0) (TestECDH_RemotePublicKeyNotOnCurve, line 1764) | connectedhomeip | 1 / 1 |
| SPAKE2+ (3.10) | `SPAKE2P_RFC_test_vectors.h` (draft-01, with identities): both roles, X, Y, L, Z, V, Ka, Ke, KcA, KcB, cA, cB byte for byte (TestSPAKE2P_RFC, line 2473) | connectedhomeip | 4 / 4 |
| | `SPAKE2P_POINT_VALID`, `_POINT_RW`, `_POINT_MUL`, `_POINT_MUL_ADD`, `_FE_RW` | connectedhomeip | 40, 10, 20, 20, 7 / same |
| | Test Set #01 verifier: passcode 20202021, 1000 iterations, salt "SPAKE2P Key Salt" gives w0 and L (TestPASESession.cpp lines 67-82, TestOnlyCommissionableDataProvider.h lines 58, 74) | connectedhomeip | 1 / 1 |
| | M and N on the curve and equal to the listed compressed points; Context prefix bytes | spec 3.10, 3.10.3 | 3 / 3 |
| Crypto_DRBG (3.1) | none (see below) | | |

Own negative tests on top: wrong MIC, ciphertext, AAD, nonce; truncated and short ciphertext;
a failed Open wipes its output; strict DER rejections (15 malformed encodings); points that are
the identity, off the curve, compressed or too short for ECDH and SPAKE2+; wrong cA and cB; calls
out of order. Fuzz targets: `FuzzSignatureFromDER`, `FuzzDecodePoint`, `FuzzAEADOpen`, `FuzzSPAKE2P`.

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Crypto_PBKDF salt | spec 3.9 puts 16..32 bytes on `Crypto_PBKDFParameterSet` only | `PBKDF` refuses other salts, as CHIP's `pbkdf2_sha256` does (tcId 12, 13) | PASE is the only user; RFC 7914 vectors run through `pbkdf2SHA256` |
| `PAKEValues` | iterations and salt come from the parameter set | refuses iterations outside 1000..100000, salts outside 16..32 and invalid passcodes | spec 3.9, 5.1.1.6, 5.1.7.1 |
| Crypto_KDF, Crypto_PBKDF length | bits | bytes | always a multiple of 8 |
| SPAKE2+ identities | spec 3.10.3: none (two zero lengths) | `NewProver`/`NewVerifier` take none; the RFC vectors' identities go through the unexported constructors | |
| SPAKE2+ flow | spec 4.14.1: Pake1 pA, Pake2 pB + cB, Pake3 cA | `Prover.Finish` checks cB before returning cA and Ke; `Verifier.Finish` returns Ke only after cA checks; each object runs once and stops after any error | no key leaves before confirmation; one guess per object |
| AEAD sizes | | `Seal` panics on a wrong nonce size or payload over 65535 bytes (`cipher.AEAD` convention, the caller builds both); `Open` returns `ErrInvalid` | network input never panics |

## Not covered yet

- Crypto_DRBG (3.1) has no vectors: it is `crypto/rand`, i.e. the operating system's generator
  (`getrandom`, `arc4random_buf`, `ProcessPrng`). Only in Go's FIPS 140-3 mode does it pass through
  an SP 800-90A DRBG, which is what 3.1 names; see the review notes.
- Crypto_TRNG (3.2): left to the operating system.
- Crypto_VerifyChain, Crypto_VerifyChainDER (3.5.5, 3.5.6): belong to the certificate package.
- `SPAKE2P_FE_MUL_test_vectors.h`: CHIP's field multiplication API, which mcrypto has no use for.
- Procedures built on these primitives and their vectors (group key, privacy key and session ID
  derivation of TestGroup_* tests, compressed fabric ID, CASE, the Check-In counter rules): tested
  where those procedures are implemented.

## Security review fixes

| Finding | Fix | Test |
|---|---|---|
| #2 caller-supplied randomness | `PA`, `Respond`, `GenerateKey`, `Sign`, `DRBG` take no reader and use crypto/rand; only unexported `pa`, `respond`, `generateKey`, `drbg` take one, for the vectors | signature assertions at the end of `spake2p_test.go` |
| #3 retry after a failed step | any error in `PA`, `Respond` or `Finish` ends the object; the PASE layer must count a failed `Respond` as a failed commissioning attempt (spec 5.5: exit after 20) | `TestPASEOneShotAfterError` |
| #4 math/big on secrets | `scalar` reduces mod n bit by bit on 4 x uint64 with masks; -M, -N precomputed so `negScalar` is gone; `randomScalar` range check constant time | `TestScalarReduction` (20000 random inputs and edges vs math/big; allocations), `TestIsScalar`, `TestSpakeNegPoints` |
| #5 secrets left in memory | x, w0, w1, Z, V, Ka, Ke, KcA, KcB, expected cA cleared after `Finish` and on every error; Ke returned as a copy | `TestPASEWipe` |
| #6 forbidden passcodes | `ValidPasscode` (spec 5.1.1.6 range, 5.1.7.1 list) checked by `PAKEValues`/`PAKEVerifier`; `onboarding.ValidPasscode` delegates to it | `TestPAKEValuesPasscode` |
| 2nd review: transcript copies | `spakeTranscript` allocates its exact size, `spakeSchedule` clears it and Ka‖Ke; AES-CT wipes its temporaries | `TestSpakeTranscriptWiped` |
| 2nd review: fips140=only | CCM/CTR call the block's own `NewCTR`, so the constant-time AES works under `GODEBUG=fips140=only` | `TestAESCTFIPSOnly` |
| m1/pase review: state of an abandoned exchange | `Prover.Wipe`, `Verifier.Wipe` zero the secrets held midway and end the object; the PASE layer calls them on abort and timeout | `TestPASEWipeMidway` |
| #7 malleable signatures | `Verify` documents that (r, s) and (r, n-s) both verify | `TestVerifyAcceptsNegatedS` |

## Platform

- AES: `crypto/aes` is constant time only with AES instructions (x86 AES-NI, ARMv8 Crypto
  Extensions); without them Go uses lookup tables indexed by key and data, which can leak keys
  through cache timing to code on the same machine.
  - 32-bit ARM (Pi Zero, Pi 1, Pi 2, 32-bit OS on any Pi): fixed. `block_arm.go` selects
    `aesct.go`, a port of BearSSL's bitsliced aes_ct64 (MIT, notice in the file). Go has no AES
    instructions on 32-bit ARM, so no detection is needed. Tests: FIPS-197 C.1,
    SP 800-38A F.1.1/F.5.1, differential against crypto/aes, `FuzzAESCT`, and every official CCM
    vector again through it (`TestOfficialVectorsAESCT`); the whole package passes on linux/arm/v6
    under QEMU.
  - 64-bit OS on Pi 3, 4, Zero 2 (Cortex-A53/A72 without the Crypto Extensions): open. Choosing
    per CPU needs feature detection (golang.org/x/sys/cpu or own); waiting on that decision.
  - Cost on ARMv6 (QEMU on Apple M, relative only): one block 2.4 us vs 5.5 us, 1 KiB CCM seal
    71 us vs 304 us (crypto/aes vs constant time). A Matter message is a few hundred bytes.

## For reviewers

- `p256.go`: the point arithmetic is crypto/elliptic's P-256, whose core (nistec) is constant time.
  Scalars no longer touch math/big (finding #4), but the affine coordinates crypto/elliptic hands
  back are big.Int, so Z and V pass through math/big on encoding. A leak would need local timing
  measurement of PASE.
- `aead.go`: own CCM. The tag compare is `subtle.ConstantTimeCompare`; Open decrypts before it
  verifies and wipes the output on failure.
- Received points go through `crypto/ecdh` validation (uncompressed, on curve, not the identity)
  before any arithmetic; a computed identity aborts the exchange.

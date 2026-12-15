# cert conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`, vendored
unchanged in `third_party/connectedhomeip/credentials-tests/` and read at test time (each case
names its file and line):

- `src/credentials/tests/TestChipCert.cpp` (37 tests) with `CHIPCert_test_vectors.cpp`,
  `CHIPCert_error_test_vectors.cpp`, `CHIPCert_unit_test_vectors.cpp`

- `src/credentials/tests/TestDeviceAttestationCredentials.cpp` (19 tests) and
  `TestCertificationDeclaration.cpp` (17 tests) with `CHIPAttCert_test_vectors.cpp`
- `src/crypto/tests/TestChipCryptoPAL.cpp` (TestCSR_*, TestX509_*) and
  `DacValidationExplicitVectors.h`, vendored in `third_party/connectedhomeip/crypto-tests/`
- `credentials/test/certification-declaration/` (ten test CDs and the test CD signing
  certificate) and the test PAAs in `credentials/paa-root-certs/`

and Matter Core Specification 1.6.1: 4.3.2.2, 6.1, 6.2.2, 6.2.3.1, 6.3.1, 6.4.6.1, 6.5, 11.18.4.6-9, F.1, F.2, F.3 (rules, the 6.5.15 example certificates
and the 4.3.2.2 example copied as vectors, sections cited, no text).

Run them with `go test ./cert -v`: CHIP ports are `TestCHIP*`, spec rules and examples `TestSpec*`.
Fuzz targets: `FuzzParseTLV` (whatever decodes re-encodes, has a DER form and converts back to the
same TLV), `FuzzParseDER` (whatever decodes converts to TLV and back to the same DER), `FuzzParseCSR`,
`FuzzDecodeNOCSRElements`, `FuzzDecodeAttestationElements` and `FuzzDecodeCertificationElements`
(decoded elements re-encode to the same fields), `FuzzParseCD`, `FuzzParseAttestationCert`.

## Counts

| Source | What | Passing |
|---|---|---|
| TestChipCert_ChipToX509 (:184) | 18 test certificates TLV to DER byte for byte; Err01 (bad tag) rejected | 19 / 19 |
| TestChipCert_ChipToX509_ErrorCases (:222) | `gTestCert_ChipToX509_ErrorCases` rejected | 43 / 43 |
| TestChipCert_X509ToChip (:290) | 18 test certificates DER to TLV byte for byte | 18 / 18 |
| TestChipCert_X509ToChip_ErrorCases (:313) | `gTestCert_X509ToChip_ErrorCases` rejected | 50 / 50 |
| TestChipCert_ChipDN (:327) | type, ID, fabric ID of a 5-RDN DN; a 6th RDN refused | ported |
| TestChipCert_CertType (:1215), _CertId (:1257) | 11 certificates | 11 / 11 |
| TestChipCert_ExtractNodeIdFabricId (:1847) | node and fabric IDs of 10 NOCs; ICAC without fabric ID | 11 / 11 |
| TestChipCert_ExtractOperationalDiscoveryId (:1963) | compressed fabric ID of 10 NOC/RCAC pairs | 10 / 10 |
| TestChipCert_ExtractAndValidateCATsFromOpCert (:2019) | CATs of 10 NOCs; RCAC, CAT version 0 and CAT twice rejected | 13 / 13 |
| TestChipCert_ExtractSubjectDNFromChipCert (:2152) | subject DN of 6 certificates from TLV and from DER | 12 / 12 |
| TestChipCert_ExtractPublicKeyAndSKID (:2231) | the 16 certificates of the test and FWSign01 | 17 / 17 |
| TestChipCert_ChipCertLoad_ErrorCases (:236) | `gTestCert_ChipCertLoad_ErrorCases` refused by `ParseTLV` + `Set.Add` | 40 / 40 |
| TestChipCert_ValidateChipRCAC_ErrorCases (:255) | `gTestCert_ValidateChipRCAC_ErrorCases` refused by `ValidateRCAC` | 84 / 84 |
| TestChipCert_GetCertType_ErrorCases (:266) | `gTestCert_GetCertType_ErrorCases` load, `Type` fails or is unspecified (one difference below) | 11 / 11 + 1 |
| TestChipCert_CertValidation (:380) | path building table: load orders, two roots, missing CA or root, untrusted root, CA without is-ca / key usage / keyCertSign, path length 0, critical future extension, required type | 28 / 29 |
| TestChipCert_CertValidTime (:593) | 15 times (current and Last Known Good) x 3 policies | 45 / 45 |
| TestChipCert_ValidateChipRCAC (:859) | 8 certificates | 8 / 8 |
| TestChipCert_CertValidityPolicyInjection (:914) | 7 times x 5 policies (default, strict, LKGT, accept, reject) | 35 / 35 |
| TestChipCert_CertUsage (:1103) | 56 key usage and key purpose requirements on leaf and CA | 56 / 56 |
| TestChipCert_DecodingOptions (:1305) | self-signed root verifies | ported |
| TestChipCert_LoadDuplicateCerts (:1333) | duplicates (same certificate, same trust) are not added | ported |
| TestChipCert_GenerateRootCert (:1366), _GenerateRootFabCert (:1438) | issue with and without a future extension and with no expiry, convert, decode, validate; wrong subject type, issuer != subject, bad serial refused | ported |
| TestChipCert_GenerateICACert (:1465), _GenerateNOCRoot (:1517), _GenerateNOCICA (:1582), _GenerateVidVerificationSignerCert (:1628) | the same for ICAC, NOC (root- and ICA-issued, TLV and DER forms agree) and VVSC; node/fabric/issuer type errors | ported |
| TestChipCert_VerifyGeneratedCerts (:1704), _NoICA (:1781) | issued chains verify (`VerifyOperational`); plus a fabric ID mismatch fails | ported |
| TestChipCert_CATIdentifierZeroIsValid (:2109) | CAT 0x00000001 issues and round-trips | ported |
| TestCSR_Verify (TestChipCryptoPAL.cpp:1948) | good CSR (NULL parameters in the algorithm) gives its key; trailing garbage, bad signature, too big, too small, not a SEQUENCE refused | 6 / 6 |
| TestCSR_GenDirect (:2114), TestCSR_GenByKeypair (:2158) | `NewCSR` verifies with its key; corrupting the signature fails | ported |
| TestDACVerifierExample_NocsrInformationVerification (TestDeviceAttestationCredentials.cpp:828) | NOCSR elements, challenge, signature with the DAC key, nonce; wrong signature and wrong nonce refused; the arrays equal spec F.3 | 3 / 3 |
| TestDACVerifierExample_AttestationInfoVerification (TestDeviceAttestationCredentials.cpp:682) | full `VerifyAttestation` (DAC chain to the test PAA store, attestation signature, nonce, CD signature with the test CD key, CD against chain and Basic Information); 7 tampered inputs, an empty PAA store and an unknown CD signer refused | 10 / 10 |
| TestDACVerifierExample_CertDeclarationVerification (:757) | CD verifies, content is `sTestCMS_CDContent`, `CheckCD` passes | ported |
| TestAttestationTrustStore (:895) | PAA lookup by SKID: two found, short and empty SKID invalid, unknown not found (the buffer-size case has no counterpart) | 5 / 5 |
| TestCD_EncodeDecode (TestCertificationDeclaration.cpp:317), _CertificationElementsDecoder (:453) | two elements byte for byte both ways, product ID lookup | 2 / 2 |
| TestCD_EncodeDecode_Errors (:358) | 4-octet vendor ID and swapped tags refused (encode buffer size has no counterpart) | 2 / 2 |
| TestCD_CMSSignAndVerify (:392), _CMSVerifyAndExtract (:423) | sign with a random and the known key, verify; both signed messages verify with the signer key and certificate, content and key ID extracted; message 01 equals spec F.1 | ported |
| TestCD_EncodeDecode_Random (:499) | 100 product IDs and 10 authorized PAAs round-trip, lookups | ported |
| TestCD_DefaultCdTrustStore (:596) | untrusted CD signer unknown, test CD verifies, untrusted key added then verifies | ported |
| TestX509_VerifyAttestationCertificateFormat (TestChipCryptoPAL.cpp:2724) | PAA, PAI, DAC profiles incl. the path length and malformed SKID/AKID arrays of DacValidationExplicitVectors.h | 15 / 15 |
| TestX509_CertChainValidation (:2774) | 20 path cases (validity at the DAC's notBefore, wrong chaining, no ICA); the 2 empty-argument cases have no counterpart | 20 / 20 |
| TestX509_IssuingTimestampValidation (:2958) | 11 cases; empty arguments have no counterpart | 11 / 11 |
| CHIPAttCert_test_vectors | the 50 DACs that are not issuer certificates: each finds its PAI and verifies to the test PAAs, except the intended validity failures and the two-CDP DAC (below) | 50 / 50 |
| credentials/test/certification-declaration | ten test CDs verify with the test signing certificate; IDs match the file names | 10 / 10 |
| spec 6.2.2.3-5 | example DAC (both encodings), PAI, PAA form a chain; wrong roles refused | ported |
| spec 6.2.2.2 | the ten fallback-method commonName examples (valid and invalid) | 10 / 10 |
| spec F.1 | both example CDs verify with the sample signing certificate; content and the second's origin IDs and authorized PAA | 2 / 2 |
| spec F.2 | attestation elements decode (timestamp, nonce, vendor fields skipped), signature verifies, embedded CD verifies | ported |
| spec 11.18.4.8, F.3 | NOCSR elements decode (CSR, nonce, vendor_reserved1 and 3) and encode back byte for byte; the F.3 CSR gives the candidate operational key | ported |
| spec 6.5.11.4-5, 6.5.12 | `KeyID` reproduces the 6.5.15.1 SKID; issued RCAC has AKID = SKID | ported |
| CHIPCert_unit_test_vectors | 16 certificates decode, round-trip through DER and chain as drawn in the header (7 chains); a NOC under the wrong root fails | 24 / 24 |
| spec 6.5.15.1-3 | example RCAC, ICAC, NOC: TLV to DER and back, byte for byte | 6 / 6 |
| spec 4.3.2.2 | compressed fabric ID example | 1 / 1 |
| spec 6.1.1, 6.5.6.4 | hex encoding of Matter RDNs, the DN examples (legal and illegal) | ported |
| spec 6.5.7, RFC 5280 4.1.2.5 | not-after 0 and 99991231235959Z, UTCTime/GeneralizedTime split, bad times | ported |
| spec 6.5.14 | sample of invalid certificates (order, sig-algo, sizes, undefined values) | ported |
| spec 6.5.15 | the examples verify as a chain (`VerifyOperational`), expire after not-after, fail without the ICAC | 3 / 3 |
| spec 6.5.12, 6.5.11.6 | per-type extension rules (13 violations), critical future extension rejected, non-critical accepted | ported |

## Not portable and why

- TestDeviceAttestationCredentials: the DAC provider, harness JSON and revocation tests
  (`TestDACProvidersExample_*`, `TestHarnessDACProvider*`, `*ChainSegmentSelection`,
  `TestJson*`, `TestMalformedJson*`, `TestDACRevocationDelegateImpl*`) test connectedhomeip's
  provider and revocation plumbing; revocation (spec 6.2.4) is not implemented yet.
  `TestDACVerifierRefusesCsaCdRootAsPaa` needs the CSA CD root in a PAA store; the CD trust store
  slot tests (`TestCD_TrustStore*`) test CHIP's fixed-size store, here `CDKeys` is a map.
- TestChipCryptoPAL ML-DSA attestation tests: spec 1.6.1 defines P-256 only.

- "Failure due to lack of TBS hash" (TestChipCert.cpp:506): a parsed `Cert` always has its
  TBSCertificate, there is no decode flag to leave it out.

- PDC network identity tests (`TestChipCert_PDCIdentity*`, the compact form of PDCID01 in
  `TestChipCert_ChipToX509`): the per-device credential identity is a connectedhomeip feature with
  no counterpart in spec 1.6.1. The full TLV form of PDCID01 converts byte for byte.
- The negative serial numbers of the `Generate*` tests: `Template.SerialNumber` is unsigned bytes;
  zero and over-20-byte serials are refused instead.
- `TestChipCert_KeypairConversion`, the CATValues serialisation in `TestChipCert_ChipDN`: CHIP
  storage formats.

## Deliberate differences

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Strictness | CHIP decodes some invalid encodings and rejects them later | both parsers reject every encoding whose conversion would not reproduce the signed bytes: non-canonical DER (times in the wrong ASN.1 type, non-minimal integers and bit strings, explicit `critical FALSE`), path-len without is-ca, a Matter extension OID inside future-extension, an off-curve public key, a duplicated extension | a certificate that does not round-trip cannot have its signature checked |
| TLV form | spec Appendix A allows any integer and length width; CHIP's encoder writes the minimal one | `ParseTLV` accepts only the minimal form, so a certificate has one TLV encoding (all 73 decodable TLV vectors are minimal) | TLV bytes can be compared or hashed as identity |
| Empty DN | CHIP loads a TLV certificate with an empty subject (`RCAC_Subject_MatterId_Missing`) | rejected at decode | spec 6.5.2: issuer and subject are `LIST [ length 1.. ]` |
| Sizes | CHIP limits buffers | TLV over 400 bytes and DER over 600 bytes rejected in both directions | spec 6.1.3 |
| Serial number | | 1..20 bytes, non-negative, minimal DER INTEGER content | spec 6.5.4, RFC 5280 4.1.2.2 |
| Matter RDN values | | node ID in the operational range, fabric ID not 0, CAT version not 0, 8 or 16 uppercase hex digits in X.509 | spec 6.1.1, 6.5.6.3, 6.5.14 |
| Validity policy | spec 3.5.6: current time, else Last Known Good Time; a Node MAY choose to ignore validity failures | `VerifyOptions.Now` / `LastKnownGood` and a `ValidityPolicy`; the default is CHIP's (enforces only a trusted current time), `StrictPolicy` and `LastKnownGoodPolicy` as CHIP's examples | the node picks the policy; ported tests run all three |
| Path search | CHIP bounds it by the set size only | `Set` holds at most 10 certificates and paths of at most three (NOC, ICAC, RCAC; spec 6.4.5) | the search is exponential in a hostile set |
| `VerifyOperational` | CHIP checks the chain in `FabricTable` and CASE | one call: RCAC, ICAC and NOC rules (6.5.12), path with signatures and validity, key usage digitalSignature and both purposes, the anchor is the given RCAC, ICAC really in the path, fabric IDs of RCAC/ICAC equal the NOC's (6.5.6.3) | CASE and AddNOC need exactly this |
| CSR | spec 6.4.6.1: any subject; CHIP limits a CSR to 255 bytes | `NewCSR` writes O=CSR and no attributes, like CHIP; `ParseCSR` accepts any subject and attributes, the ecdsa-with-SHA256 identifier with or without NULL parameters, up to RESP_MAX (900) bytes | CHIP's own good-CSR vector has NULL parameters; 255 is a CHIP buffer size, not a spec rule |
| DAC with a repeated extension | CHIP accepts `DAC_FFF1_8000_0000_2CDPs` (two CRL distribution point extensions) | rejected (`crypto/x509`) | RFC 5280 4.2: a certificate must not include more than one instance of an extension |
| DAC, PAI, PAA parsing | CHIP accepts negative serial numbers and repeated extensions | `crypto/x509` (Go 1.23 and later) rejects both, so a few real DACs in the field could fail attestation here | RFC 5280 4.1.2.2 and 4.2; revisit if the DCL shows such certificates |
| Critical extensions on DAC, PAI, PAA | | unknown critical extensions and critical name or policy constraints are rejected (not enforced here) | RFC 5280 4.2; CHIP rejects them too |
| Attestation scope | spec 6.2.3.1 also requires revocation checks, DCL lookups, firmware information | `VerifyAttestation` does the chain, signatures, nonce, CD signature and CD rules (incl. dac_origin and authorized_paa_list); revocation, DCL and firmware information are left to the commissioner | not needed for M1 (we are the device) |
| Certification elements | spec 6.3.1: unknown context tags are ignored | decoder enforces tag order, skips tags after 11, rejects a NUL in certificate_id | the TLV writer refuses NUL-terminated strings (A.11.2); same for DN strings |
| Type rules | | decoding applies the type-independent rules; `Cert.Type` applies spec 6.5.6.3 (exactly one Matter identifier, at most one fabric ID, CATs only in a NOC, at most 3 with distinct identifiers) | as CHIP's `GetCertType`; certificates with a bad subject still convert |

## Not covered yet

- Device attestation revocation (spec 6.2.4), DCL lookups and firmware information checks.
- `ValidateVVSC` and firmware signing certificate rules: they are issued and typed, not validated.
- A differential check against `chip-cert` (both conversions and issuance) in `contract/`.

# Onboarding payload conformance against the connectedhomeip tests

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/setup_payload/tests/`: TestQRCode.cpp, TestManualCode.cpp, TestQRCodeTLV.cpp,
  TestSetupPayload.cpp, TestAdditionalDataPayload.cpp, FuzzBase38.cpp, FuzzBase38Decode.cpp,
  FuzzBase38PW.cpp, run_python_setup_payload_test.py (TestHelpers.h holds the shared fixtures)
- `src/lib/support/verhoeff/tests/TestVerhoeff.cpp`
- `src/setup_payload/python/` has no tests of its own (Base38.py, SetupPayload.py are the
  modules run_python_setup_payload_test.py imports)

Ported in `chip_test.go`, `chip_python_test.go` and `fuzz_test.go`; every case names its
file and line. Spec 1.6.1 section 5.1 examples and rules are in `spec_test.go`, each citing
its section or table. Run them with `go test ./onboarding -run 'CHIP|Spec' -v`.

## Counts

| Source | Functions | Ported | Partially ported | Not applicable | Failing / skipped |
|---|---|---|---|---|---|
| TestQRCode.cpp | 21 | 19 | 2 | 0 | 0 |
| TestManualCode.cpp | 20 | 16 | 1 | 3 | 0 |
| TestQRCodeTLV.cpp | 13 | 8 | 3 | 2 | 0 |
| TestSetupPayload.cpp | 4 | 4 | 0 | 0 | 0 |
| TestAdditionalDataPayload.cpp | 12 | 0 | 0 | 12 | 0 |
| TestVerhoeff.cpp | 1 | 1 | 0 | 0 | 0 |
| Fuzz targets (3 files) | 5 | 5 | 0 | 0 | 0 |
| run_python_setup_payload_test.py | 2 | 1 | 1 | 0 | 0 |
| **Total** | **78** | **54** | **7** | **17** | **0** |

Every ported case passes. No official case is skipped. "Partially ported" means the
encoding part is ported and the rest is API with no equivalent here (caller-supplied
buffers, two generator entry points).

Spec tests (`spec_test.go`): 19 functions covering 5.1.1.1, 5.1.1.6, Tables 58-61 and 63-66,
5.1.3.2 (minimum length, 255-character limit), 5.1.4.1-5.1.4.2, 5.1.5 and 5.1.5.3 (both TLV
byte examples), 5.1.6, 5.1.7, 5.1.7.1, 5.1.8, plus 2.5.2-2.5.3 and the 5.7.3.3 example payloads
(`MT:-MOA57ZU02IT2L2BJ00`, `MT:-MOA5.GB00V68T62O10`, `610403146665521046600` all decode to
VID 0xFFF1, PID 0x1234 as their URLs say).

## Deliberate differences

| Case | connectedhomeip | Us | Why |
|---|---|---|---|
| Discovery capability bit 0 (SoftAP) | produced and accepted in Produce mode | same | spec 1.6.1 Table 60 reserves bit 0 (SHALL be 0), but the official default payload uses it (TestHelpers.h:57) and most QR cases build on it; open question below |
| Manual code digit groups over their range (digits 2-6 > 65535, 7-10 > 8191) | masked silently | `ErrInvalid` | Tables 63, 64 give the ranges; the parser is then canonical (fuzzed) |
| Manual code separators | strips `-` only | strips `-` and spaces | spec 5.1.4.2 names dashes and spaces |
| QR text with other content (`Z%MT:ABC%`) | QR parser extracts the `%`-delimited segment | `ParseQRCode` needs `MT:` at the start; `ExtractQRCode` does the extraction | spec 5.1.3.1 defines the string as prefix + content; FromStringRepresentation also needs the prefix at the start |
| `Parse` (FromStringRepresentation) | validates QR codes in Produce mode | Consume mode | a commissioner should accept capability bits reserved today |
| TLV element types | keeps only strings and integers; a numeric Matter-common tag other than 0 is a parse error; vendor integers must fit int32; serial number uint32 | keeps any TLV element; checks Table 65 types and ranges; serial number up to 8 bytes | spec Table 65 (PBKDF iterations and salt, number of devices, timeout), 5.1.5.1 |
| Bytes after the anonymous structure | ignored | `ErrInvalid` | spec 5.1.5: all elements in one anonymous top-level structure |
| QR code over 255 characters | generated | `QRCode` refuses, `QRCodeUnchecked` allows | spec 5.1.3.2, Payload Limits |
| Reserved Matter-common tags 0x05-0x7F | parse error if numeric, else accepted | refused in Produce, accepted in Consume | spec Table 65 |

## Open questions

1. Bit 0 of the discovery capabilities: follow the spec (refuse in `QRCode`) and give up the
   official default payload, or keep connectedhomeip's behavior? Kept for now.
2. connectedhomeip fails to parse a QR code carrying PBKDF iterations (tag 1) or other numeric
   Matter-common tags. We can generate such codes; chip-tool would refuse them. Nothing uses
   them yet.

## TestQRCode.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestRendezvousFlags (39) | ported | 15 capability combinations write and read back |
| TestCommissioningFlow (101) | ported | |
| TestMaximumValues (115) | ported | through `QRCodeUnchecked` (allowInvalidPayload) |
| TestPayloadByteArrayRep (132) | ported | bit string of the default payload |
| TestPayloadBase38Rep (140) | ported | `MT:M5L90MP500K64J00000` |
| TestBase38 (153) | partially ported | all encode, decode, invalid-character and chunk-overflow cases; output buffer size and NUL termination cases not applicable |
| TestBitsetLen (315) | ported | |
| TestSetupPayloadVerify (320) | ported | Produce and Consume modes |
| TestInvalidQRCodePayload_WrongCharacterSet (360) | ported | |
| TestInvalidQRCodePayload_WrongLength (373) | ported | |
| TestConcatenatedQRCodePayload_WrongAPI (386) | partially ported | no single-payload public API; the internal one-payload decoder refuses the concatenated content |
| TestPayloadEquality (396) | ported | `Payload.Equal` |
| TestPayloadInEquality (404) | ported | |
| TestQRCodeToPayloadGeneration (415) | ported | |
| TestGenerateWithShortDiscriminatorInvalid (437) | ported | |
| TestGenerateWithoutRendezvousInformation (456) | ported | |
| TestExtractPayload (475) | ported | `ExtractQRCode`, all 19 cases |
| TestPopulatePayloadsInvalidValues (498) | ported | |
| TestPopulatePayloadsMarginalValues (514) | ported | `ParseQRCode` does not validate values, as the official parser |
| TestPopulatePayloadsSinglePayload (540) | ported | |
| TestParseMultiplePayloads (553) | ported | with `kConcatenatedQRCode`; spec test also generates it with `ConcatQRCode` |

## TestManualCode.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestDecimalRepresentation_PartialPayload (82) | ported | |
| TestDecimalRepresentation_PartialPayload_RequiresCustomFlow (91) | ported | |
| TestDecimalRepresentation_FullPayloadWithZeros (101) | ported | |
| TestDecimalRepresentation_FullPayloadWithoutZeros_DoesNotRequireCustomFlow (113) | ported | |
| TestDecimalRepresentation_FullPayloadWithoutZeros (124) | ported | |
| TestGenerateAndParser_ManualSetupCodeWithLongDiscriminator (146) | ported | |
| TestDecimalRepresentation_AllZeros (189) | ported | |
| TestDecimalRepresentation_AllOnes (200) | ported | through `ManualCodeUnchecked` |
| TestPayloadParser_FullPayload (222) | ported | including the dashed form |
| TestGenerateAndParser_FullPayload (262) | ported | |
| TestGenerateAndParser_PartialPayload (282) | ported | |
| TestPayloadParser_PartialPayload (299) | ported | |
| TestShortCodeReadWrite (365) | ported | |
| TestLongCodeReadWrite (382) | ported | |
| TestPayloadParser_InvalidEntry (412) | ported | error kinds mapped: INVALID_STRING_LENGTH → `ErrLength`, INVALID_INTEGER_VALUE → `ErrSyntax`, INVALID_ARGUMENT → `ErrInvalid`, INTEGRITY_CHECK_FAILED → `ErrCheckDigit`; payload stays empty |
| TestCheckDecimalStringValidity (463) | partially ported | check digit part; the too-short cases are the parser's length check |
| TestCheckCodeLengthValidity (491) | not applicable | internal helper; lengths covered by TestPayloadParser_InvalidEntry and TestShortCodeCharLengths |
| TestDecimalStringToNumber (502) | not applicable | internal helper (strconv here) |
| TestReadCharsFromDecimalString (521) | not applicable | internal helper |
| TestShortCodeCharLengths (556) | ported | |

## TestQRCodeTLV.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestOptionalDataAddRemove (38) | ported | `SetVendorString`, `SetVendorInt`, `RemoveElement` (`ErrNotFound`) |
| TestSimpleWrite (84) | partially ported | one generator here; its output is checked against the known string instead of a second entry point |
| TestSimpleRead (100) | ported | |
| TestOptionalTagValues (117) | ported | |
| TestSerialNumberAddRemove (138) | ported | |
| TestOptionalDataWriteSerial (159) | partially ported | generation succeeds; the "no TLV buffer" error has no equivalent |
| TestOptionalDataWrite (182) | partially ported | as above |
| TestOptionalDataReadSerial (199) | ported | string and numeric serial |
| TestOptionalDataReadVendorInt (210) | ported | |
| TestOptionalDataReadVendorString (218) | ported | |
| TestOptionalDataRead (226) | ported | |
| TestOptionalDataWriteNoBuffer (233) | not applicable | the generator sizes its own buffer |
| TestOptionalDataWriteSmallBuffer (243) | not applicable | as above |

## TestSetupPayload.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestFromStringInvalidValues (33) | ported | `Parse` |
| TestFromStringNumericCode (52) | ported | |
| TestFromStringSinglePayload (68) | ported | |
| TestFromStringMultiplePayloads (82) | ported | together with TestParseMultiplePayloads |

## TestAdditionalDataPayload.cpp

All 12 tests (lines 111, 122, 135, 148, 159, 182, 196, 211, 220, 229, 237, 245) are not
applicable: they cover the Additional Data payload with the Rotating Device Identifier, which a
device serves during discovery (BLE C3, DNS-SD), not the Onboarding Payload of spec 5.1. They
belong to the discovery and BLE packages.

## TestVerhoeff.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestVerhoeff (26) | ported | all valid, invalid, transposition, long, invalid-character and empty cases |

## Fuzz targets

| Official target | Ours |
|---|---|
| FuzzBase38.cpp `LLVMFuzzerTestOneInput` (21) | `FuzzBase38RoundTrip` |
| FuzzBase38Decode.cpp `LLVMFuzzerTestOneInput` (14) | `FuzzDecodeBase38`, which also checks the decoding is canonical |
| FuzzBase38PW.cpp `Base38DecodeFuzz` (18) | `FuzzDecodeBase38` |
| FuzzBase38PW.cpp `Base38RoundTripFuzz` (37) | `FuzzBase38RoundTrip` |
| FuzzBase38PW.cpp `FuzzQRCodeSetupPayloadParser` (67) | `FuzzParseQRCode`, which also re-encodes what parses |

Ours only: `FuzzParseManualCode` (a parsed code encodes back to the same digits) and
`FuzzParseNFCRecord`.

## run_python_setup_payload_test.py

| Test (line) | Status | Notes |
|---|---|---|
| test_onboardingcode_parsing (121) | ported | all 13 codes, fields as the Python SetupPayload reports them |
| test_code_generation (103) | partially ported | chip-tool is not run; our generator must produce exactly the chip-tool-checked codes of the parsing data set for the same six parameter sets, which then parse back as verify_generated_payloads requires |

# TLV conformance against the connectedhomeip tests

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/lib/core/tests/TestTLV.cpp`: 56 `TEST_F` functions, ported in `chip_test.go`
- `src/controller/python/tests/test_tlv.py`: 9 test methods, ported in `chip_python_test.go`

Run them with `go test ./tlv -run CHIP -v`. Every case names its origin (file, test, line).

## Counts

| | Functions | Ported | Partially ported | Not applicable |
|---|---|---|---|---|
| TestTLV.cpp | 56 | 20 | 21 | 15 |
| test_tlv.py | 9 | 6 | 2 | 1 |

Ported cases: 143 (107 from TestTLV.cpp, 36 from test_tlv.py). Passing: 143. "Partially ported"
means the encoding or validity part is ported and the rest is API without an equivalent here.

Our Writer always picks the smallest width. Where CHIP writes a wider form on purpose
(`preserveSize`), the official bytes are checked in the decode direction and the values round-trip.

## Fixed after porting

| Case | Was | Now |
|---|---|---|
| CheckValidateCharStringRejectsNulBytes (line 5130), trailing NUL on write | `Writer.String("abc\x00")` succeeded | `ErrInvalid`; spec A.11.2: senders SHALL NOT include a terminating null |
| CheckTLVPutStringSpan (line 2655), string over 4 GiB | 4-byte length truncated, corrupt output | 8-byte length (spec A.9, A.11.2 allow it); CHIP returns an error instead |

## Deliberate differences

| Case | CHIP | Us | Why |
|---|---|---|---|
| CheckDataMacro Encoding5 (line 1724), CheckCHIPUpdater AppendedEncoding2/3 (lines 1913, 2051), CheckTLVWriter CopyElement (line 3182) | reads and writes structures with a repeated member tag | `ErrBadTag` on read and write | spec A.5.1: tags of structure members are unique |
| UTF-8 read tests (lines 5172, 5289, 5314, 5335, 5396, 5453, 5544) | default build accepts invalid UTF-8 on read (`CHIP_CONFIG_TLV_VALIDATE_CHAR_STRING_ON_READ` off) | `ErrInvalid`, the tests' strict-mode expectation | spec A.11.2: the value SHALL be valid UTF-8 |
| CheckValidateCharStringRejectsNulBytes (line 5130), interior and leading NUL | the shared predicate refuses any NUL | accepted on read and write | the spec forbids only a terminating NUL; this is CHIP policy |

On read we accept a trailing NUL, as CHIP's default build does (lines 5268, 5304, 5364, 5486).

## TestTLV.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CheckSimpleWriteRead (1557) | ported | Writer produces Encoding1 byte for byte; Decode gives ReadEncoding1's tree |
| TestIntMinMax (1593) | partially ported | kinds, values and smallest widths of min/max of every width; narrowing getters (`Get(int8_t&)` etc.) have no equivalent |
| CheckPrettyPrinter (1651) | not applicable | pretty printer; its encoding is Encoding1, covered above |
| CheckOctetStringPrettyPrinter (1701) | partially ported | the octet string element (`50 0000 08 …`); printed text not applicable |
| CheckDataMacro (1724) | ported | Encoding1 as above; Encoding5 is a deliberate difference (repeated tags) |
| CheckTLVUtilities (1782) | partially ported | Encoding2 written byte for byte; Find and Count (18) over the Decode tree; Iterate and predicate Find not applicable |
| CheckTLVEmptyFind (1875) | partially ported | finds the empty array in the Decode tree; Find API not applicable |
| CheckPacketBuffer (2248) | partially ported | Encoding1 decode; packet buffer backing store not applicable |
| CheckCircularTLVBufferSimple (2290) | not applicable | circular buffer and eviction |
| CheckCircularTLVBufferStartMidway (2340) | not applicable | circular buffer |
| CheckCircularTLVBufferEvictStraddlingEvent (2390) | not applicable | circular buffer |
| CheckCircularTLVBufferEdge (2453) | not applicable | circular buffer |
| CheckTLVPutStringOverrun (2610) | not applicable | fixed-size output buffer; our Writer grows |
| CheckTLVPutStringF (2625) | partially ported | string round trip; printf formatting not applicable |
| CheckTLVPutStringSpan (2655) | partially ported | round trip passes; over 4 GiB uses an 8-byte length (fixed) |
| CheckTLVPutStringFCircular (2704) | not applicable | circular buffer |
| CheckTLVByteSpan (2769) | ported | |
| CheckTLVCharSpan (2800) | partially ported | strings round-trip whole; cutting at IS1 is a data model convention of `Get(CharSpan&)` |
| CheckTLVGetLocalizedStringIdentifier (2855) | partially ported | truncated element and wrong type ported; LSID parsing is data model, not TLV |
| CheckTLVSkipCircular (2959) | not applicable | circular buffer |
| CheckBufferOverflow (2999) | not applicable | chained packet buffers; the encoding is Encoding1, covered |
| CheckGetBytesWrittenSince (3039) | partially ported | bytes `0401 0402 0403`; checkpoint API not applicable |
| CheckGetBytesWrittenSinceAcrossBuffers (3062) | not applicable | chained packet buffers |
| CheckGetBytesWrittenSinceAfterWrapAround (3076) | not applicable | circular buffer |
| CheckStrictAliasing (3118) | ported | full decode of sIdentifyResponseBuf |
| CheckTLVWriter (3416) | partially ported | CopyContainer as Encode(Decode) == Encoding1; CopyElement is a deliberate difference; PreserveSize decoded from the 105 bytes; EmptyString `0c00`; ErrorHandling: open container and End without container (wrong-type containers cannot be expressed) |
| CheckTLVReader (3919) | partially ported | Skip, Dup, ErrorHandling, InPractice, NextOverContainer and SkipOverContainer ported; TruncatedReads as `IsFloat32`; Uninitialized as the zero Reader; Expect not applicable (no Expect API) |
| CheckTLVBasics (4064) | ported | TestItems and TestContainers, values checked after decode |
| CheckCHIPUpdater (4073) | partially ported | TLVUpdater not applicable; its byte arrays are decoded: Encoding2, Encoding3, AppendedEncoding4, DeletedEncoding5 pass, AppendedEncoding2/3 are deliberate differences |
| CheckCloseContainerReserve (4105) | not applicable | space reservation in a fixed buffer |
| TLVReaderFuzzTest (4421) | ported | deterministic: every single-byte mutation of Encoding1 (CHIP's fixed values and all 255 XOR masks) fails or decodes to a different tree |
| CheckGetStringView (4523) | ported | |
| CheckGetByteView (4613) | ported | |
| CheckTLVScopedBuffer (4689) | not applicable | scoped buffer ownership |
| TestUninitializedWriter (4734) | not applicable | no uninitialized state: `NewWriter()` and the zero Writer are ready |
| CheckGetStringBoundsCheck (5004) | not applicable | caller-supplied C buffer sizes |
| CheckValidateCharStringRejectsMalformedUtf8 (5109) | ported | rejected on read, Decode and write |
| CheckValidateCharStringRejectsNulBytes (5130) | partially ported | trailing NUL on write refused (fixed); interior and leading NUL a deliberate difference |
| CheckValidateCharStringAcceptsConformantStrings (5160) | ported | |
| CheckUtf8ValidationOnReadRejectsInvalidSequences (5172) | ported | strict expectation, a deliberate difference from the default build |
| CheckUtf8ValidationOnReadAcceptsValidSequences (5206) | ported | |
| CheckUtf8ValidationOnWriteRejectsInvalidSequences (5226) | ported | |
| CheckUtf8ValidationOnWriteAcceptsValidSequences (5257) | ported | |
| CheckUtf8ValidationOnReadRejectsBomWithEmbeddedNulls (5268) | ported | accepted, as in CHIP's default build |
| CheckUtf8ValidationOnReadAcceptsMaxLength1ByteForm (5278) | ported | |
| CheckUtf8ValidationOnReadValidatesBytesAfterInformationSeparator1 (5289) | ported | strict expectation |
| CheckUtf8ValidationOnReadRejectsPlainTrailingNul (5304) | ported | accepted, as in CHIP's default build |
| CheckUtf8ValidationOnReadValidates2ByteLengthForm (5314) | ported | strict expectation |
| CheckTLVGetLocalizedStringIdentifierRejectsInvalidUtf8Prefix (5335) | partially ported | UTF-8 verdict on the whole element; LSID not applicable |
| CheckTLVGetLocalizedStringIdentifierRejectsTrailingNulPrefix (5364) | partially ported | as above |
| CheckTLVGetLocalizedStringIdentifierParityThroughPublicApi (5396) | partially ported | as above |
| CheckLsidOverloadStrictPathRejectsInvalidUtf8Prefix (5453) | partially ported | as above |
| CheckLsidOverloadStrictPathRejectsTrailingNulPrefix (5486) | partially ported | as above |
| CheckLsidOverloadStrictPathAcceptsConformantPrefix (5519) | partially ported | as above |
| CheckLsidOverloadStrictPathRejectsInvalidUtf8AfterIs1 (5544) | partially ported | as above |
| CheckUtf8ValidationOnWriteEnforcedAtSingleEntryPoint (5579) | ported | |

## test_tlv.py

| Test (line) | Status | Notes |
|---|---|---|
| TestTLVWriter.test_int (30) | partially ported | all 14 encodings; values beyond int64 do not fit Go's `int64` |
| TestTLVWriter.test_uint (90) | partially ported | all 4 encodings; -1 and 2^64 do not fit Go's `uint64` |
| TestTLVWriter.test_list (115) | ported | |
| TestTLVReader.test_int (140) | ported | |
| TestTLVReader.test_uint (153) | ported | |
| TestTLVReader.test_structure (168) | ported | three descriptor payloads, byte for byte on re-encode |
| TestTLVReader.test_list (182) | ported | |
| TestTLVReader.test_nesting_depth_limit (198) | ported | `MaxDepth` is 32, as in Python |
| TestTLVTypes.test_list (216) | not applicable | Python `TLVList` container API |

## specVectors in tlv_test.go

`specVectors` was typed from the spec, Appendix A. Compared with the bytes above:

- Same bytes in an official source: int8 42 `002a`, int8 -17 `00ef`, int32 -170000 `02f067fdff`,
  null `14`, empty struct `1518` (all in Encoding1), empty array `1618` (test_tlv.py nesting).
- Same value bytes, different tag or type code: float32 17.9 and float64 17.9 (Encoding1, tagged);
  int64 40000000000 (value bytes from Encoding1's uint64, type `03` from test_tlv.py).
- Only the type code or tag form is confirmed: false/true `08`/`09`, uint8 `04`, UTF-8 `0c`, octets `10`,
  list `17`, context tag `20`, common profile 2-byte `40` and 4-byte `60`, implicit 2-byte `80` and
  4-byte `a0`, fully qualified 6-byte `c0`.
- Not in any official source: float32 0, 1/3, +inf, -inf; float64 0, 1/3; "Hello!" and "Tschüs";
  octets 00..04; empty list; struct {0 = 42, 1 = -17}; array [0..4]; list [[1, 0 = 42, 2, 3, 0 = -17]];
  array [42, -170000, {}, 17.9, "Hello!"]; every specific tag example; the fully qualified 8-byte tag
  form (`e0`), used only by PreserveSizeWrite, which checks just the total length.

## Updating

Refetch both files at a new SHA with
`gh api repos/project-chip/connectedhomeip/contents/<path>?ref=<sha> -H "Accept: application/vnd.github.raw"`,
diff against the pinned commit, port new cases and update this table and the SHA in both test files.

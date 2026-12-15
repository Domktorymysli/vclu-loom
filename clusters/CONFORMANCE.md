# Cluster TLV conformance against the connectedhomeip tests

What is checked: the TLV encoding of generated cluster structs, command fields and event fields (`EncodeTLV`,
`DecodeTLV`; a fabric-sensitive event gets the global FabricIndex field, 7.14.4) and the data model value types in `dm`. Interaction Model framing (AttributeDataIB,
chunking, fabric filtering) and cluster server behaviour are not part of this layer.

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

| File | Ported in |
|---|---|
| `src/app/tests/TestDataModelSerialization.cpp` | `clusters/internal/unittesting/chip_test.go` |
| `src/controller/python/tests/test_generated_cluster_objects.py` | `clusters/internal/unittesting/chip_test.go` |
| `src/controller/python/tests/test_cluster_objects.py` | `clusters/internal/pyobjects/chip_test.go` |
| `src/app/tests/TestAttributeValueEncoder.cpp`, `TestAttributeValueDecoder.cpp` | `clusters/accesscontrol/chip_test.go` |
| `src/app/tests/TestNumericAttributeTraits.cpp` | `dm/chip_test.go` |
| `src/app/tests/suites/TestCluster.yaml` | `dm/chip_test.go` |

Run them with `go test ./dm ./clusters/... -run CHIP -v`. Every case names its origin (file, test, line).

The Unit Testing cluster used by these tests is not in `data_model/`; the types they need are
written by hand in the data_model format in `cmd/loomgen/testdata/` (from `test-cluster.xml` and
the Python test's dataclasses) and generated like any cluster into `clusters/internal/`.

## Counts

| | Tests | Ported | Partially ported | Disagree | Not applicable |
|---|---|---|---|---|---|
| TestDataModelSerialization.cpp | 11 | 8 | 1 | 2 | 0 |
| test_generated_cluster_objects.py | 3 | 3 | 0 | 0 | 0 |
| test_cluster_objects.py | 14 | 12 | 0 | 0 | 2 |
| TestAttributeValueEncoder.cpp | 13 | 0 | 1 | 0 | 12 |
| TestAttributeValueDecoder.cpp | 2 | 0 | 2 | 0 | 0 |
| TestNumericAttributeTraits.cpp | 19 | 0 | 19 | 0 | 0 |
| TestCluster.yaml (integer writes) | 80 steps | 80 | 0 | 0 | rest of the file |

Ported cases: 17 from TestDataModelSerialization.cpp (some tests have several encodings), 5 from
test_generated_cluster_objects.py, 12 from test_cluster_objects.py, 3 from the attribute value
encoder and decoder, 11 value groups covering the 19 traits tests, 80 YAML steps. All pass; the
two disagreements are ported with our expectation and say so in the test.

## Disagreements

| Case | CHIP | Us | Why |
|---|---|---|---|
| OptionalFields (line 491) | decodes SimpleStruct without its mandatory field `a`, keeps the old value | `ErrMissing` on field A | spec 7.4.1: elements SHALL be present per their conformance |
| ExtraField (line 557), as written | its "extra" tag `kE + 1` is now field `f`, so the struct lacks `g` and `h`; CHIP decodes it | `ErrMissing` | as above; the test's intent (an unknown tag is skipped) is ported separately with all fields plus tag 9 and passes |

## Deliberate differences

| Case | CHIP | Us | Why |
|---|---|---|---|
| EncAndDecSimpleStructNegativeEnum (line 188) | unknown enum value 10 decodes as `kUnknownEnumValue` (4) | value 10 kept | spec 7.19.2.19 leaves unknown values to the receiver (server answers CONSTRAINT_ERROR); clamping is a CHIP API choice. Checking known values is a cluster server job |
| InvalidListType (line 720) | struct decodes, the list iterator fails later | `DecodeTLV` fails with `ErrType` | we decode lists eagerly; same verdict |
| Integer widths | struct fields of odd widths (`int24` etc.) are plain C++ ints, not range-checked on decode | `ErrRange` when the value does not fit the width, or hits the null marker of a nullable type | spec 7.19.1.3, 7.19.1.4; CHIP checks only nullable ranges (`Decode.h` line 180) |
| Strings with a terminating NUL | accepted on read (default build) | `ErrInvalid` in `dm.GetString`; the `tlv` Reader itself still accepts it | spec A.11.2: senders SHALL NOT; keeps decode and encode symmetric (the Writer refuses it) |
| Nullable bitmaps | refuse only all-ones (TestCluster.yaml line 1739: 254 is accepted, 255 is CONSTRAINT_ERROR) | same as CHIP | spec 7.19.1.2 says a nullable bitmap SHALL NOT permit use of the most significant bit; we read that as a rule for cluster authors, not the decoder |

## TestDataModelSerialization.cpp

| Test (line) | Status | Notes |
|---|---|---|
| EncAndDecSimpleStruct (134) | ported | |
| EncAndDecSimpleStructNegativeEnum (188) | partially ported | round trip passes; enum clamping is a deliberate difference |
| EncAndDecNestedStruct (231) | ported | |
| EncAndDecDecodableNestedStructList (285) | ported | |
| EncAndDecDecodableDoubleNestedStructList (421) | ported | |
| OptionalFields (491) | disagree | missing mandatory field is an error here |
| ExtraField (557) | disagree | literal case refused; unknown-tag intent ported and passing |
| InvalidSimpleFieldTypes (621) | ported | bool for uint8, UTF-8 string for octstr: both `ErrType` |
| InvalidListType (720) | ported | eager decoding, same verdict |
| NullablesOptionalsStruct (976) | ported | the three encodings of NullablesOptionalsEncodeDecodeCheck (line 811) |
| NullablesOptionalsCommand (983) | ported | same, on TestComplexNullableOptionalRequest |

## test_generated_cluster_objects.py

| Test (line) | Status | Notes |
|---|---|---|
| test_simple_struct (30) | ported | |
| test_double_nested_struct_list (43) | ported | |
| test_nullable_optional_struct (68) | ported | all three CheckData calls (lines 89, 99, 106) |

## test_cluster_objects.py

Encode cases compare our bytes, decoded with `tlv.Decode`, with the tree the Python TLVReader
returns, including signedness (`uint` fields unsigned, `int` fields signed). Decode cases write the
Python native value and decode it into the struct.

| Test (line) | Status | Notes |
|---|---|---|
| TestClusterObjects.test_basic_encode (50), test_basic_decode (55) | ported | |
| test_struct_w_array_encode (75), test_struct_w_array_decode (80) | ported | |
| test_struct_w_string_and_string_encode (104), _decode (111) | ported | |
| test_struct_with_array_of_struct_with_array_encode (141), _decode (162) | ported | Python's empty `W=[]` decodes to a nil slice |
| TestAttributeDescriptor.test_basic_encode (201), test_basic_decode (206) | ported | through `dm.PutInt`/`dm.GetInt`; no attribute codecs yet |
| test_struct_encode (224), test_struct_decode (229) | ported | |
| test_array_encode (247), test_array_decode (252) | not applicable | list-valued attribute codecs are not generated yet |

## TestAttributeValueEncoder.cpp, TestAttributeValueDecoder.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestEncodeFabricScoped (252) | partially ported | the AccessControlExtensionStruct element `15 3001 00 24fe 01 18` byte for byte, both ways; fabric filtering and the AttributeReportIB around it are IM work |
| TestOverwriteFabricIndexInStruct (60), TestOverwriteFabricIndexInListOfStructs (93) | partially ported | the write form without FabricIndex decodes; loading the accessing fabric into it is IM work |
| TestEncodeNothing, TestEncodeBool, TestEncodeListOfBools1/2, TestEncodeEmptyList1/2, TestEncodeListChunking, TestEncodeListChunking2, TestEncodePreEncoded, TestEncodeListOfPreEncoded, TestEncodeListOfFabricScopedPreEncoded, TestEncodeFabricFilteredListOfPreEncoded (123-773) | not applicable | AttributeDataIB framing, chunking, pre-encoded values: `im/` |

## TestNumericAttributeTraits.cpp

All 19 tests are partially ported: each test's working values (unsigned 17, `0x123456`, …; signed
pairs such as 8388335 and -8379887) round-trip in plain and nullable fields of their width, and the
null marker (all ones unsigned, most negative signed) fits a plain field and is `ErrRange` in a
nullable one. The LE/BE storage layouts are attribute storage, not TLV, and the LE/BE twins share
their values. Lines: UINT8 41, SINT8 89, SimpleEnum 143, UINT24 203/251, SINT24 299/364,
UINT40 441/489, SINT40 536/601, UINT48 678/726, SINT48 774/839, UINT56 916/964, SINT56 1012/1077.

## TestCluster.yaml

Every `writeAttribute` step with a literal value on an integer, bitmap, enum, epoch or vendor-id
attribute (79 steps, plus line 2494, NULLABLE_INT64S, whose value is a C++ expression): the value
is decoded and encoded at the attribute's width and nullability; CONSTRAINT_ERROR there is
`ErrRange` here. Range-restricted attributes (constraints, not types), strings, floats, structs and
the reads are server behaviour and not applicable to this layer.

## Not from connectedhomeip

- Spec tables 7.19.1.3 and 7.19.1.4 (every width, nullable and not), the 10.3.1 width example, the
  7.19.2 type table and the derived ranges of 7.19.2.1, 7.19.2.2, 7.19.2.9: `dm/dm_test.go`.
- Per generated package (`*_tlv_test.go`, from `internal/codectest`): zero-value round trip,
  unknown members (context, container, fully qualified tag) skipped per spec 7.4.1 and 10.3.10, and
  `FuzzTLV`: any input a decoder accepts re-encodes stably and does not alias the input.
- `clusters/levelcontrol/spec_test.go`: hand-made MoveToLevel vectors. No official byte-level
  vectors exist for On/Off, Level Control, Window Covering or Descriptor fields; the cluster tests
  in `src/app/clusters/*/tests` exercise server behaviour through generated C++ objects.

## Updating

Refetch the files at a new SHA with
`gh api repos/project-chip/connectedhomeip/contents/<path>?ref=<sha> -H "Accept: application/vnd.github.raw"`,
diff against the pinned commit, port new cases, update this table, the SHA in each test file and,
if test-cluster.xml changed, `cmd/loomgen/testdata/unittesting`.

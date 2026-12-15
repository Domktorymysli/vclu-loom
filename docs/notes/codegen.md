# Codegen notes

`cmd/loomgen` over 14 clusters (On/Off, Level Control, Identify, Groups, Scenes Management, Window Covering, Descriptor, Access Control and the
root clusters for commissioning) from
connectedhomeip `data_model/1.4.2`, plus two test-only clusters in `cmd/loomgen/testdata`.

## Decisions (TLV encoding, 13.12.2026)

- **`dm` package** for data model value types (spec 7.18, 7.19): `Optional[T]` (absent vs present,
  zero value absent) and `Nullable[T]` (null vs value, zero value null); an optional nullable field is
  `Optional[Nullable[T]]`. Named Go types for the base and derived types (`dm.Uint24`, `dm.Percent`,
  `dm.EndpointNo`, ...) and one table, `dm.SpecTypes`, from spec short name to Go type, TLV kind and
  width, which the generator reads. Hand-written, stdlib + `tlv` only.
- **Ranges are checked on both encode and decode** at the type's width (`uint24` refuses 2^24);
  nullable integers lose the null marker of spec 7.19.1.3/7.19.1.4 (all ones unsigned, most negative
  signed), which is how CHIP and TestCluster.yaml behave. Null itself is the TLV null element.
  Semantic ranges of derived types (percent 0-100, temperature >= -273.15 °C) are `Valid()` methods,
  not decode errors: out of range there is CONSTRAINT_ERROR, a server decision.
- **Generated methods**: `EncodeTLV(w, tag) error` and `DecodeTLV(r) error` (reader on the element)
  on every struct, every command request (`<Name>Request`) and response (`<Name>Response`), including
  commands without fields (empty struct). Field IDs are context tags (spec 10.3.10); lists are TLV
  arrays (10.3.8), decoded eagerly into slices (nil when empty).
- **Decode rules**: unknown members are skipped, whatever their tag form or type (spec 7.4.1); a
  missing mandatory field is `dm.ErrMissing` (7.4.1 "Elements SHALL be present..."), which CHIP does
  not check; wrong TLV type is `tlv.ErrType`; errors are wrapped in `dm.FieldError` with the field
  name. Repeated tags are already refused by the tlv Reader (A.5.1).
- **Conformance on the wire**: only plain `M` is mandatory. Anything else (`O`, `[LT]`, feature
  names, choices, `D`, `desc`) is `Optional`, because the codec does not know the feature map.
- **Unknown enum values are kept** (CHIP clamps to kUnknownEnumValue); checking them is cluster work.
- **Strings**: `dm.GetString` refuses a terminating NUL (spec A.11.2) so that whatever decodes
  re-encodes; the tlv Reader alone still accepts it. Octet strings are copied out of the input.
- **Fabric-scoped structs** get the implicit global field `FabricIndex dm.FabricIndex` (ID 0xFE,
  spec 7.13 Table 96), always encoded, not required on decode. TODO(fabric): omitting it on write
  and request payloads, loading the accessing fabric, and dropping fabric-sensitive fields for other
  fabrics (spec 7.19.1.9, 7.6.5) belong to `im/`.
- **Widths of local enums and bitmaps** are not in the XML: enum8 unless a value exceeds 0xFF;
  bitmaps take the smallest map width holding their highest bit. A map16 with only low bits defined
  would come out map8 and refuse 0x100 on decode (none such in the current clusters).
- **`*WithOnOff` commands** of Level Control take the fields of the command without OnOff.
- **SemanticTagStruct** (spec 7.19.2.46) is hand-written in `dm` (1.4.2 has no globals XML); its
  Label conformance (`MfgCode != NULL, M`) is not evaluated.
- **Tests**: official ports first (`clusters/CONFORMANCE.md`). The Unit Testing cluster is not in
  `data_model/`, so its types are transcribed into `cmd/loomgen/testdata` and generated into
  `clusters/internal` (test-only). Each generated package also gets a generated `*_tlv_test.go`
  running `internal/codectest`: zero-value round trip, unknown members skipped, and `FuzzTLV` over all
  its structs (accepted input must re-encode stably and not alias the input).
- **Access Control** XML is fetched for fabric-scoped structs and the one official byte-level
  struct vector (TestAttributeValueEncoder.cpp, TestEncodeFabricScoped).

## What the XML makes hard

- **License header.** Every XML file starts with a CSA copyright notice that forbids publishing or modifying the document, although it sits in the Apache-2.0 connectedhomeip repo. The XML is therefore fetched at generation time (`make data-model`, checked against `third_party/connectedhomeip/data_model/1.4.2.sha256`), not vendored; see `docs/public-release.md`.
- **Conformance is a tree, not a flag.** `mandatoryConform`/`optionalConform` wrap `feature`, `attribute`, `condition`, `notTerm`, `andTerm`, `orTerm`; `otherwiseConform` is an ordered list (`P, [LF & ABS]`); `optionalConform choice="a" more="true"` is a choice group (`O.a+`). The spike renders it to the spec's short notation as a string; `model` needs a real AST and an evaluator over features and present attributes.
- **Same attribute twice.** Level Control lists `MinLevel` (0x0002) twice with opposite conformance (`[LT]` / `[!LT]`) and different defaults and constraints. Constants dedupe; the metadata table keeps both rows. `model` needs "pick the variant whose conformance holds".
- **Deprecated entries have no type.** Window Covering 0x0014–0x0016, 0x0018–0x0019 are just `name` + `deprecateConform`. Generated as constants marked deprecated.
- **Global types are not in the cluster file.** Descriptor `TagList` uses `SemanticTagStruct` defined elsewhere; 1.4.2 ships no globals (1.5.1 has `globals/`). Now mapped through `dm.SpecTypes`; an unknown type is a generator error.
- **Placeholders.** A disallowed field without a type (`KeySetReadAllIndices.DoNotUse`, `X`) and enum
  items named `ReservedForFutureUse` (repeated in `NodeOperationalCertStatusEnum`) are skipped.
- **Untyped fields.** `OffWithEffect.EffectVariant` is `enum8` whose meaning depends on another field; stays `uint8`.
- **Commands without fields in the XML.** Level Control `*WithOnOff` commands (0x04–0x07) have no fields listed; the spec says "same as the command without OnOff". The generator copies the fields by name.
- **Multi-bit bitmap fields.** `bitfield from/to` (Window Covering `OperationalStatusBitmap`) are 2-bit enums packed in a bitmap; spike emits masks only, real code wants getters and a nested enum.
- **Derived clusters** (`hierarchy="derived"`, several `clusterId` per file, e.g. Mode Select bases) are not in this set; the spike rejects files with more than one `clusterId`. Need base + derived merge rules.
- **Constraints and defaults are free-form.** `default="desc"`, `"MS"`, `"null"`, `"empty"`; constraints reference other attributes (`between MinLevel..MaxLevel`). Kept raw / ignored for now.
- **Device types** use `feature code="" name="Lighting"` (name only) and `attribute code="0x0002"` (not `id`), and narrow cluster constraints per device type. Not parsed in the spike.
- **Naming.** Enum items collide across enums (`Up` in MoveModeEnum and StepModeEnum); constants are prefixed with the type name minus `Enum`/`Bitmap`, and a bitmap keeps its full name when an enum already took the prefix (`SimpleEnum`/`SimpleBitmap`). Duplicate identifiers stop the generator.

Open questions:

- ~~Nullable and optional fields both become pointers~~: decided, `dm.Optional`/`dm.Nullable`.
- Should decoders also refuse an out-of-range value of a field constraint (`max 254` on MoveToLevel Level)? Today that is left to cluster servers (CONSTRAINT_ERROR), as in CHIP.
- Attribute value codecs (bare values, lists of structs, fabric-filtered lists) are not generated yet; they come with `im/`.
- Decoded lists are not capped at 65535 entries (spec 10.3.8); the input size bounds them.
- One package per cluster with per-package `AttributeID`/`CommandID` types, or shared types in `model`?
- Generate the metadata as data in `model` (one table for all clusters) instead of per package?

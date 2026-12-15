# fabric conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`, vendored
unchanged in `third_party/connectedhomeip/case-tests/` (certificates and keys from
`credentials-tests/CHIPCert_test_vectors.cpp`), read at test time through `internal/chipvec`:

- `src/credentials/tests/TestFabricTable.cpp` (31 tests)
- `src/credentials/tests/TestGroupDataProvider.cpp`: TestIpk only (IPK and operational group key)
- `src/protocols/secure_channel/tests/TestCASESession.cpp`: DestinationIdTest

and Matter Core Specification 1.6.1: 3.5.6, 3.5.6.1, 4.3.2.2, 4.14.2.3 (Validate Sigma1
Destination ID), 4.14.2.4, 4.14.2.6.1, 4.17.2, 7.5.2, 11.18.4.5 (rules and the examples of
4.3.2.2, 4.14.2.4 and 4.17.2 copied as vectors, no text).

Run them with `go test ./fabric -v`: CHIP ports are `TestCHIP*` in `chip_test.go`, spec rules
`TestSpec*` in `spec_test.go`. CHIP's `TestOnlyLocalCertificateAuthority` is
`internal/testca` (fresh keys, `cert` issuing helpers). Fuzz target: `FuzzLoad` (arbitrary index,
metadata and Last Known Good Time records next to a good fabric: `New` fails or loads fabrics that
keep the table's invariants).

`src/lib/core/tests/TestCHIPKeyIds.cpp` was checked and not ported: it tests the legacy CHIP key
ID encoding, not the compressed fabric ID (which has no CHIP test of its own; `TestCompressedFabricId`
in TestFabricTable.cpp is empty). The compressed fabric ID is checked against spec 4.3.2.2 here and
in `cert` (TestChipCert_ExtractOperationalDiscoveryId, 10 pairs).

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestFabricTable.cpp | 31 | 12 | 7 | 12 |
| TestGroupDataProvider.cpp (IPK part) | 1 | 1 | 0 | 0 |
| TestCASESession.cpp DestinationIdTest | 1 | 1 | 0 | 0 |

All ported cases pass.

## TestFabricTable.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestLastKnownGoodTimeInit (284) | ported | |
| TestCollidingFabrics (300) | ported | `Config.PermitColliding` is CHIP's `PermitCollidingFabrics` |
| TestUpdateLastKnownGoodTime (351) | partially ported | the seven build times and the commit paths, with reload. The revert paths differ on purpose: CHIP raises Last Known Good Time while the fabric is pending and reverts it; we raise it only on `Commit` (TestSpecPendingFabricLKGT) |
| TestSetLastKnownGoodTime (512) | ported | |
| FailAddNocAndUpdateNocIfIcacSubjectDnIsInvalid (605) | partially ported | tests 1 (Add) and 3 (peer verification); test 2 is UpdateNOC |
| TestAddMultipleSameRootDifferentFabricId (1275), TestAddMultipleSameFabricIdDifferentRoot (1397) | partially ported | identities, indices, reload; CHIP's storage key counts and `ShouldAdvertiseIdentity` (mDNS) do not apply |
| TestPersistence (1494) | ported | identities, root keys, certificates, signatures with the reloaded keys, next index 3 |
| TestFabricLabelChange (2403) | partially ported | set, refuse 36 bytes, persist; the revert and UpdateNOC parts wait for the fail-safe |
| TestFabricLookup (2537) | ported | |
| ShouldFailSetFabricIndexWithInvalidIndex (2575), ShouldFailSetFabricIndexWhenInUse (2597), ShouldAddFabricAtRequestedIndex (2608) | ported | `NewFabric.Index` is CHIP's `SetFabricIndexForNextAddition` |
| ShouldFailSetFabricIndexWithPendingFabric (2585) | ported | `ErrPending` |
| TestFetchCATs (2638) | ported | |
| TestAddNocRootCollision (2668) | ported | `ErrExists` is `CHIP_ERROR_FABRIC_EXISTS`; nothing changes in memory or storage |
| TestInvalidChaining (2828) | ported | with and without ICAC |
| TestCommitMarker (2998) | partially ported | the index record is our commit marker: files of an unlisted index are ignored and overwritten (TestSpecIndexIsCommitMarker); CHIP's marker records a pending UpdateNOC |
| DeleteFabricCallsDelegate (3213) | partially ported | removal and storage cleanup; delegates are the node's job |
| TestBasicAddNocUpdateNocFlow (682), TestAddNocFailSafe (1804), TestUpdateNocFailSafe (2029), TestAddRootCertFailSafe (2353), TestSequenceErrors (2398) | not portable yet | fail-safe pending/commit/revert and UpdateNOC: Operational Credentials cluster (step 5) |
| TestEphemeralKeys (2943) | not applicable | ephemeral keys come from `mcrypto.GenerateKey` |
| TestCompressedFabricId (2532) | not applicable | empty in CHIP |
| VidVerification* (3256, 3388, 3455, 3598, 3892) | not portable yet | VID verification (VVSC) |

## TestGroupDataProvider.cpp

TestIpk (1014): the epoch key `kIpkEpochKeyFromSpec` derives `kExpectedIpkFromSpec` with
compressed fabric ID 87E1B004E235A130; a fabric without an IPK has none (`ErrNoIPK`), `SetIPK`
installs one with its start time. The group key set storage itself (other tests) belongs to the
Group Key Management cluster.

## Specification rules (spec_test.go)

| Section | Test |
|---|---|
| 4.3.2.2 compressed fabric identifier example | TestSpecCompressedFabricID |
| 4.17.2 operational group key example | TestSpecOperationalGroupKey |
| 4.14.2.4 example from the IPK epoch key through the operational IPK to the destination identifier | TestSpecDestinationIdentifierExample |
| 4.14.2.6.1 second newest EpochStartTime for the initiator; the responder tries every epoch key | TestSpecIPKSelection |
| 4.14.2.3 Validate Sigma1 Destination ID over all fabrics; node, fabric, root, random each change it | TestSpecMatchDestinationAllFabrics |
| 3.5.6, 3.5.6.1 trusted time vs Last Known Good Time | TestSpecValidityPolicy |
| 7.5.2 index range, allocation after the last one, wrap, full table | TestSpecIndexAllocation |
| operational key belongs to the NOC | TestSpecKeyMatchesNOC |
| 11.10.7.2 fail-safe: a pending fabric is usable, not persisted, does not move Last Known Good Time; Revert restores everything, Commit persists and raises the time; OnRemove hooks run on Remove and Revert | TestSpecPendingFabricLKGT |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Identity | spec: root public key + fabric ID | `Find`, uniqueness and `MatchDestination` compare the root public key and IDs; certificate bytes are never compared as identity | a certificate has one TLV form (`cert`), but re-issued roots keep their key |
| Time policy for CASE and Add | spec 3.5.6: trusted time, else Last Known Good Time; a node MAY ignore validity failures. CHIP's default policy accepts a certificate expired at Last Known Good Time | `VerifyOptions`: a trusted time from `Config.Now` checks both bounds; without it Last Known Good Time checks not-after only (`cert.LastKnownGoodPolicy`); `Config.Policy` overrides | the spec's literal rule: Last Known Good Time is a lower bound of the real time, so it shows expiry but not "not yet valid" |
| Last Known Good Time | 3.5.6.1: initial value is the firmware build time; updated at commissioning; may go back, not before the build time or any not-before. CHIP raises it when AddNOC is pending and reverts it with the fail-safe | `Config.BuildTime`; `Commit` (not `AddPending`) raises it to the latest not-before of the chain; `SetLastKnownGood` refuses earlier values; stored as epoch-s. Without `BuildTime` and `Now`, expiry is not checked until a fabric's not-before sets the time | a pending AddNOC with a far-future not-before cannot lock the other fabrics out of CASE, whatever the fail-safe does |
| Fail-safe | 11.10.7.2: AddNOC is committed by CommissioningComplete or reverted when the fail-safe expires | `AddPending` (in memory, usable for CASE), `Commit`, `Revert`; one pending fabric at a time; `Add` is both at once | the General Commissioning cluster (step 5) drives it |
| Removal | 11.18.6.12 RemoveFabric removes the fabric's sessions and data | `Remove` and `Revert` run the `OnRemove` hooks; the CASE responder registers one that closes the fabric's sessions and deletes its resumption records | |
| Index allocation | 7.5.2: 1..254; CHIP: next after the last allocated, wrapping, skipping used | as CHIP; the next index is stored | indices are not reused soon after a removal |
| Table size | CHIP_CONFIG_MAX_FABRICS 16 | `DefaultMaxFabrics` 16 | |
| Label conflict | 11.18.6.11 LabelConflict | not checked here | the Operational Credentials cluster answers it |
| Persistence | | one record per certificate, the 32-byte key scalar (0600 with `storage.File`), metadata (vendor, label, IPK epoch keys) and an index written last as the commit marker; a record that does not load fails `New` | fail closed: a damaged fabric is not silently dropped |
| Secrets | | key and metadata buffers cleared after writing; operational IPKs are cached per fabric for `MatchDestination` | the scalar inside `crypto/ecdsa` cannot be wiped from Go |

## Not covered yet

- UpdateNOC and its fail-safe; the fail-safe timer itself: step 5.
- Group key sets other than the IPK, group sessions.
- VID verification.

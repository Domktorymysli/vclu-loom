# access conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:
`src/access/tests/TestAccessControl.cpp` (22 tests), vendored in
`third_party/connectedhomeip/im-tests/`; its data tables (subjects, clusters, endpoints, device
types, `entryData1`, `checkData1`) are transcribed in `chip_test.go` with their line numbers.

Matter Core Specification 1.6.1: 6.6.2, 6.6.2.1.2, 6.6.2.2, 6.6.2.9, 6.6.2.11, 6.6.6.2, 6.6.6.3,
9.10.5, 9.10.6.3-5 (rules and the CAT examples cited, no text).

Run with `go test ./access -v`: CHIP ports are `TestCHIP*`, spec rules `TestSpec*`.

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestAccessControl.cpp | 22 | 9 | 3 | 10 |

All ported cases pass.

| Test (line) | Status | Notes |
|---|---|---|
| TestCheck (1979) | ported | all 57 `checkData1` cases over `entryData1` |
| TestAclValidateAuthModeSubject (1336), TestAclValidateFabricIndex (1519), TestAclValidatePrivilege (1555), TestAclValidateTarget (1593) | ported | every valid and invalid subject, fabric index, privilege, cluster, endpoint and device type, through Create, Update and Replace |
| MetaTest (1328), TestCreateReadEntry (1993) | ported | |
| TestFabricFilteredCreateEntry (2047), TestFabricFilteredReadEntry (2078) | ported | the expected fabric-filtered indices |
| TestDeleteEntry (2002) | partially ported | deletes runs of entries within each fabric (CHIP's index is over all fabrics; the cluster only deletes by fabric) and the fabric removal part |
| TestUpdateEntry (2704) | partially ported | the same updates, each within its entry's fabric: an update cannot move an entry to another fabric here |
| TestSubjectsTargets (2543) | partially ported | create and read back; removing a subject or target of a prepared entry is CHIP's entry API |
| TestPrepareEntry (2461), TestIterator (2416), TestCreateUpdateDeleteWithListener (2733), TestBaseDelegateDefaultMethods (2825) | not applicable | CHIP's entry delegate, iterator and listener API |
| TestGroupAuxiliary* (2111, 2135, 2172, 2191, 2259, 2352) | not portable yet | groupcast auxiliary ACL (AuxiliaryACL attribute, Groupcast), not in M1 |

## Specification rules (spec_test.go)

| Section | Test |
|---|---|
| 6.6.2.1.2 CAT subject encoding examples | TestSpecCATSubjects |
| 6.6.6.2 subject_matches: CAT identifier equal, version at least the entry's | TestSpecCATVersion |
| 6.6.2.9, 6.6.6.3 implicit Administer for a commissioning PASE subject only; no auth gets nothing | TestSpecPASEImplicitAdminister |
| 6.6.2.2 empty subjects and targets are wildcards within auth mode and fabric | TestSpecWildcards |
| 6.6.6.2 targets by device type | TestSpecDeviceTypeTarget |
| 9.10.6.3-5 limits (4 subjects, 3 targets, 4 entries per fabric), persistence per fabric, all-or-nothing replace | TestTablePersistenceAndLimits |
| 9.10.5.5 AccessControlEntryStruct conversion | TestStructConversion |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Administer covers ProxyView | spec 6.6.6.2 add_granted_privilege adds Manage, Operate, View; CHIP also ProxyView (checkData1 line 1059) | as CHIP | the official test expects it |
| Entry validation | spec spreads the rules over 6.6.2 and 9.10.5; CHIP checks them in AccessControl | `Entry.Validate` as CHIP: cluster IDs with vendor prefix up to 0xFFF4 | |
| Access Restriction List | 6.6.6.2 is_request_restricted | not implemented: no ARL, so never AccessRestricted | the Managed Device feature is not supported |
| Persistence | | one record per fabric (`acl-<index>`), the cluster struct in TLV; a record that does not decode or validate fails `NewTable` | fail closed |

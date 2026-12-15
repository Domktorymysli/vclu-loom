# failsafe conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:
`src/app/tests/TestFailSafeContext.cpp` (3 tests), vendored in `third_party/connectedhomeip/im-tests/`;
Matter Core Specification 1.6.1: 11.10.7.2, 11.10.7.2.1, 11.10.7.2.2 (rules cited, no text).

Run with `go test ./failsafe -v`.

| Test (line) | Status | Notes |
|---|---|---|
| TestFailSafeContext_ArmFailSafe (68) | ported | `TestCHIPArmFailSafe` |
| TestFailSafeContext_NocCommandInvoked (83) | ported | `TestCHIPNocCommandInvoked` |
| TestFailSafeContext_MiscellaneousElementFlagsWork (107) | partially ported | the AddTrustedRootCertificate and CSR-for-UpdateNOC flags; the Terms and Conditions and VID verification flags belong to features not implemented |

| Section | Test |
|---|---|
| 11.10.7.2 expiry runs the cleanup once with the recorded state; re-arming moves the deadline; 11.10.7.2.1 the cumulative timer is not extended | TestSpecExpiry |

The cleanup steps themselves (11.10.7.2.2) run in `behaviors/root` and are tested in `node`.

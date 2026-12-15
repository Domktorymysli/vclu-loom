# controller conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0` (cited by
line, not vendored):

- `src/controller/tests/TestAutoCommissioner.cpp` (38 tests)
- `src/controller/tests/TestSetUpCodePairer.cpp` (13 tests)
- `src/controller/tests/TestCommissioningWindowOpener.cpp` (12 tests)
- `src/controller/tests/TestExampleOperationalCredentialsIssuer.cpp` (4 tests)
- for behaviour without a test: `src/controller/AutoCommissioner.cpp`
  (GetNextCommissioningStageInternal :471), `CHIPDeviceController.cpp` (CleanupCommissioning
  :2261, the fail-safe disarm), `SetUpCodePairer.cpp`, `CommissioningWindowOpener.cpp`,
  `src/credentials/attestation_verifier/DefaultDeviceAttestationVerifier.cpp` (CD signing keys
  :139-266, test key rule :725-752; the vendored copy in `third_party/connectedhomeip/credentials-examples`),
  `src/python_testing/TC_CADMIN_1_3_4.py` (the multi-admin sequence from the commissioner side)

and Matter Core Specification 1.6.1: 2.5.5.1, 4.3, 5.1, 5.5, 5.6, 6.2.3, 6.3.1, 6.4.6, 6.5,
11.10.7, 11.18.6, 11.19.8 (numbers and rules cited, no text).

Run them with `go test ./controller -v`. The device is our own `node.Node` with a Dimmable Light
and CHIP's development attestation credentials; controllers and devices share one fake clock, a
`transport.Network` and an `mdns.MemNetwork`. The controllers' loop is the test goroutine;
blocking calls run on another goroutine and the fake clock moves only while that goroutine
waits for the loop (read from the runtime's goroutine dump), so nothing depends on timing.
Fuzz target: `FuzzCommissioning` (a device that does PASE and then answers every commissioning
request with arbitrary messages: no panic, a `CommissionError` with its step, no state left).

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestAutoCommissioner.cpp | 38 | 3 | 1 | 34 |
| TestSetUpCodePairer.cpp | 13 | 8 | 0 | 5 |
| TestCommissioningWindowOpener.cpp | 12 | 8 | 0 | 4 |
| TestExampleOperationalCredentialsIssuer.cpp | 4 | 4 | 0 | 0 |

## TestAutoCommissioner.cpp

| Test (line) | Status | Notes |
|---|---|---|
| NextCommissioningStage (:480) | ported | `TestCHIPNextCommissioningStage`: the stage order for a node on the network, recorded on a real commissioning |
| NextCommissioningStageAfterError (:506) | ported | `TestCommissionFailsAtEachStep`: the node stops answering at each step from ReadInfo to CommissioningComplete; the error names the step, the fail-safe reverts the node, a second attempt succeeds. `TestCommissionRefusedDisarms`: refusals the controller sees (attestation, regulatory, passcode) disarm at once |
| NextStageStopCommissioning (:495) | ported | `TestCommissionCanceled`: a canceled context ends it and disarms |
| DetectsCountryCodeExceedsBuffer (:93) | partially ported | `TestCHIPCommissioningParameters`: country code, setup code and node ID checked before anything is sent; the nonce checks have no equivalent (the controller draws its nonces) |
| the rest | not applicable | Wi-Fi/Thread credentials and failover, time zone, DST, NTP, ICD, PDC, JCM, Terms and Conditions, PQC attestation profiles: out of M5 |

## TestSetUpCodePairer.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CanCoalesce_NonLinkLocalSameAddressDifferentInterfaces (:265), CannotCoalesce_LinkLocalSameAddressDifferentInterfaces (:275), _DifferentLongDiscriminator (:285), _DifferentMRPConfig (:295), _DifferentAddress (:308) | ported | `TestCHIPSetUpCodePairerCoalescing` |
| NotifyDiscovered_DropsDuplicateAddressesInOneRecord (:318), NotifyDiscovered_CoalescesAcrossCallbacks (:335) | ported | same test |
| PASEFailure_DNSSDStaysAlive (:184) | ported | `TestCHIPSetUpCodePairerDiscovery`: PASE fails with a node sharing the short discriminator, discovery goes on, the right node appearing later is commissioned |
| TimeoutNoPASE_StopsAllTransports (:164) | ported | same test: the discovery timeout ends it and the browse stops |
| TimeoutDuringPASE_StopsDNSSD_PreservesOtherTransports (:145), SyncPASEFailure_ClearsCurrentPASEParameters (:215), GenericPASEClearsPreviousThreadMeshcopParameters (:125), DeferredBleDiscoveryQueuesReconnectableParams (:240) | not applicable | BLE, Thread meshcop, CHIP's internal parameter holder |

## TestCommissioningWindowOpener.cpp

| Test (line) | Status | Notes |
|---|---|---|
| OpenCommissioningWindowVerifier_Success (:70), _Failure_InvalidSalt (:85), _Failure_InvalidVerifier (:100), _Failure_InvalidIteration (:115) | ported | `TestCHIPCommissioningWindowOpener`; the Test Set #01 verifier of :52 is checked byte for byte |
| OpenCommissioningWindowPasscode_Success (:130), _Success_NoPin (:147), _Success_NoSalt (:162), _Failure_InvalidIteration (:177) | ported | the verifier sent matches the passcode returned |
| OpenJointCommissioningWindow* (:193-241) | not applicable | Joint Fabric |

The window itself is opened on our node and used by a second controller in `TestMultiAdmin`.

## TestExampleOperationalCredentialsIssuer.cpp

| Test (line) | Status | Notes |
|---|---|---|
| SuccessfulyGeneratesDistinctRandomNodeIds (:59), SuccessfulyGeneratesRandomNodeId (:72) | ported | `TestCHIPGeneratesDistinctRandomNodeIds`: 1000 IDs, all operational (2.5.5.1), none taken |
| SuccessfulyGeneratesNOCChainAfterValidation (:82) | ported | with and without an ICAC; chains verified with `cert.VerifyOperational` |
| SuccessfulyGeneratesNOCChainAfterValidationWithDataInStorage (:113) | ported | the CA reloaded from the store issues under the same root |

## Phone hand-off

`TestCommissionHandOff`: a node given as an address with a passcode and discriminator (what
Android's CommissioningService receives) is commissioned without any commissionable discovery;
`contract/m5` part b does the same with a manual code against `loom-dut -bridge`.

## Commissioner-side certification expectations

`TestMultiAdmin` follows TC_CADMIN_1_3_4 from the commissioner side: an enhanced window
with a fresh verifier (QR and manual code), a second fabric joins, both control the light,
RemoveFabric of one keeps the other, removing the last fabric leaves the node uncommissioned.

## Device attestation policy

Failures are rejected (6.2.3.1). Trusted PAAs come from a `TrustStore` (a directory of DER/PEM
files, `DirTrustStore`, as python-matter-server's `--paa-root-cert-dir`; the DCL is out of scope);
CD signing keys are the CSA keys. `AllowTestDevices` adds connectedhomeip's test PAAs and test CD
key and accepts development Certification Declarations; without it a development CD is refused
even under a trusted PAA. A CD signed with the test key must be of type development
(DefaultDACVerifier::ValidateCertificationDeclarationSignature). `TestCDKeysMatchCHIP` checks the
embedded keys and PAAs against the vendored sources.

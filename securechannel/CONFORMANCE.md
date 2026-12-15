# securechannel conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/protocols/secure_channel/tests/TestStatusReport.cpp` (4 tests)
- `src/protocols/secure_channel/tests/TestPairingSession.cpp` (9 tests)
- `src/protocols/secure_channel/tests/TestPASESession.cpp` (16 tests)
- `src/protocols/secure_channel/tests/TestCASESession.cpp` (44 tests),
  `TestDefaultSessionResumptionStorage.cpp` (6 tests), `TestSimpleSessionResumptionStorage.cpp`
  (3 tests), vendored in `third_party/connectedhomeip/case-tests/`; CHIP's credential sets
  (Root01, ICA01, Node01_01, Node01_02) from `credentials-tests/CHIPCert_test_vectors.cpp`
- for behaviour without a test: `PASESession.cpp`, `CASESession.cpp`, `CASEServer.cpp`,
  `DefaultSessionResumptionStorage.cpp`, `PairingSession.{h,cpp}`, `StatusReport.cpp`,
  `src/app/server/CommissioningWindowManager.cpp`

and Matter Core Specification 1.6.1: Appendix D, 3.5.6, 3.9, 4.11.1, 4.13.1, 4.14.1, 4.14.2,
5.5.1 (numbers, rules and the D.4 encoding examples cited, no text).

Run them with `go test ./securechannel -v`; CHIP ports are `TestCHIP*` in `chip_test.go`, spec rules
`TestSpec*` and the PASE negative cases `TestPASE*` in `spec_test.go`. Commissioner and commissionee
are full stacks (`session.Manager` over `exchange.Manager`) on `transport.Network` with `clock.Fake`
(`harness_test.go`); CHIP's tests run both PASE objects over a loopback with a real clock. The
handshakes use Test Set #01 (passcode 20202021, 1000 iterations, salt "SPAKE2P Key Salt").

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestStatusReport.cpp | 4 | 4 | 0 | 0 |
| TestPairingSession.cpp | 9 | 3 | 3 | 3 |
| TestPASESession.cpp | 16 | 10 | 5 | 1 |
| TestCASESession.cpp | 44 | 33 | 1 | 10 |
| TestDefaultSessionResumptionStorage.cpp | 6 | 6 | 0 | 0 |
| TestSimpleSessionResumptionStorage.cpp | 3 | 0 | 3 | 0 |

All ported cases pass. Fuzz targets: `FuzzDecodeStatusReport` (no panic, decode-encode gives the
input back), `FuzzDecodePASE` (every PASE decoder and the session parameters on one input; whatever
decodes re-encodes stably and keeps its lengths), `FuzzResponder` (a good PBKDFParamRequest, then two
arbitrary messages on the exchange: no panic, no session, no attempt left open after the timeout),
`FuzzDecodeCASE` (every Sigma and TBEData decoder and the resumption records; whatever decodes
re-encodes to the same fields), `FuzzCASEResponder` (a Sigma1 matching the device's fabric, then two
arbitrary messages: no panic, no session, no attempt left after the timeout).

## TestStatusReport.cpp

NoData (44), WithData (69), TestBadStatusReport (99: an empty and an absent buffer fail; also 7
bytes), TestMakeBusyStatusReport (112: 5000 ms): ported.

## TestPairingSession.cpp

| Test (line) | Status | Notes |
|---|---|---|
| PairingSessionEncodeDecodeMRPParams (75), PairingSessionEncodeDecodeTCPParams (104) | ported | |
| PairingSessionTryDecodeMissingMRPParams (141) | partially ported | no parameters at the expected tag: absent, and MRP uses the defaults. CHIP's "decode if present at this tag" is part of each message decoder here |
| TestDecodeSessionParameters (281) | ported | all eight cases (lines 284-366): the future tag 17 is ignored; without the inner end of container the message fails (CHIP: at the outer `ExitContainer`, here in one decode) |
| InitiatorDelegateCalledSynchronously (528), InitiatorNoDoubleNotification (543) | partially ported | for `Initiator.Done`: an aborted initiator reports once, synchronously, never again |
| ResponderDelegateCalledAsync (561), ResponderNoDoubleNotification (582), ResponderSafeAfterSessionObjectFreed (607) | not applicable | CHIP's asynchronous release notification and object pool lifetimes |

## TestPASESession.cpp

| Test (line) | Status | Notes |
|---|---|---|
| SecurePairingWaitTest (203) | partially ported | empty and 8-byte salts refused, Test Set #01 accepted; CHIP's null delegate has no equivalent (callbacks are optional) |
| SecurePairingStartTest (239) | ported | missing arguments fail; PBKDFParamRequest plus the peer's ack, nothing pending; a transport error fails `Pair` |
| SecurePairingHandshakeTest (404), WithCommissionerMRPTest (416), WithDeviceMRPTest (429), WithAllMRPTest (442) | ported | each side sees the other's MRP parameters, no supported transports; then an encrypted message each way |
| SecurePairingHandshakeWithPacketLossTest (457) | ported | exactly two messages lost, MRP recovers |
| Msg3StatusReportSendFailureFailsResponderPairing (472) | ported | the device's PakeFinished send fails: one failure, no session |
| ResponderIgnoresResponseTimeoutWhileWaitingForPairing (525), InitiatorIgnoresResponseTimeoutAfterPairingCompletes (578) | partially ported | CHIP calls `OnResponseTimeout` with an unrelated exchange; here no such entry point exists, so ten minutes pass before an attempt and after success without an error |
| PASEMessageArrivingOverTcpIsRejected (631) | not applicable | no TCP; PASE over a secure session is dropped by `session` (TestSpecEncryptionRules there) |
| SecurePairingHandshakeTCPParamsTest (674) | ported | supported transports and TCP sizes reach the other side, MRP stays default |
| PBKDFParamRequestWithoutTCPParametersUsesDefaults (745) | partially ported | CHIP reuses one responder object for two handshakes; ours stops after success (see below), so each handshake has its own |
| PBKDFParamRequestWithoutSessionParametersUsesDefaults (849) | ported | the request of line 816 (random 0xA5, session ID 1, no session parameters); the device answers PBKDFParamResponse and uses defaults |
| SecurePairingFailedHandshake (926) | ported | passcode 4321: one failure on each side |
| PASEVerifierSerializeTest (973) | partially ported | Test Set #01 gives the w0 and L of lines 71-81; CHIP's 97-byte serialisation is its storage format |

## TestCASESession.cpp

CASE tests run the CHIP credential sets: the device is Node01_01 under Root01/ICA01, the
commissioner Node01_02 under Root01 without ICAC, both with InitTestIpk's single all-zero epoch key
(`case_harness_test.go`). CHIP's fault injection points are an unexported hook in the two configs.
Ports are in `case_chip_test.go` (handshakes) and `casemsg_test.go` (encoders and parsers, every
`Params` struct with its line).

| Test (line) | Status | Notes |
|---|---|---|
| SecurePairingWaitTest (563), SecurePairingStartTest (591) | ported | missing arguments, Sigma1 plus the device's ack, a transport error fails the start |
| EstablishSessionWithInvalidFabricClosesTheExchange (640) | ported | index 0 and an unused index fail before anything is sent |
| SecurePairingHandshakeTest (740), SecurePairingHandshakeServerTest (749) | ported | sleepy accessory / non-sleepy commissioner MRP seen across; five messages; then an encrypted message each way |
| SecurePairingHandshakeTCPParamsTest (802), ...CustomMRPAndTCPParamsTest (857) | ported | |
| ClientReceivesBusyTest (918) | ported | one BUSY, R flag clear, acknowledging the Sigma1 |
| BadSignatureFailsCASE (979) | ported | Sigma2 and Sigma3 signatures |
| FaultInjectedSigma2NOCCorruptionKeepsDecodeError (1032), ...Sigma2DecryptCorruption... (1066), ...Sigma2WrongFabricId... (1137), ...Sigma2WrongPeerNodeId... (1172), ...Sigma3NOCCorruption... (1207), ...Sigma3WrongFabricId... (1241), ...Sigma3DecryptCorruption... (1276) | ported | the failing side reports INVALID_PARAMETER and names the cause (`ErrDecrypt`, `ErrWrongFabric`, `ErrWrongPeerNode`, `cert.ErrInvalid`) |
| ...Sigma2DecryptPassesNonAuthenticationErrorThrough (1101), ...Sigma3... (1311), FaultInjectedResumeMICDecryptPassesNonAuthenticationErrorThrough (2686) | not applicable | CHIP_ERROR_NO_MEMORY from its crypto layer |
| Sigma1WithoutSessionParametersUsesDefaults (1449) | ported | |
| DestinationIdTest (1504) | ported | in `fabric` (TestCHIPDestinationID) |
| Sigma1ParsingTest (1738), EncodeSigma1Test (1767), Sigma2ParsingTest (2026), EncodeSigma2Test (2048), ParseSigma2Resume (2283), EncodeSigma2ResumeTest (2303), ParseSigma2TBEData (3103), Sigma3ParsingTest (3238), ParseSigma3TBEData (3384) | ported | all 81 `Params` cases; kMaxMsgR2SignedEncLen 1030 and kMaxMsgR3SignedEncLen 1010 |
| SessionResumptionStorage (2398) | ported | the four vectors: resume (four messages, Sigma2_Resume), and three fallbacks to Sigma2 (five messages) |
| Sigma3StatusReportSendFailureFailsResponderWithoutSavingResumption (2504), Sigma2ResumeStatusReportSendFailureFailsInitiatorWithoutSavingResumption (2563) | ported | |
| FaultInjectedSigma2ResumeMICCorruptionSurfacesCaseSpecificCode (2637) | ported | `ErrResumeMIC` |
| SigmaErrorMapping (2740) | partially ported | CHIP maps its own error codes; the decryption and signature error classes are checked |
| SimulateUpdateNOCInvalidatePendingEstablishment (2753) | not portable yet | UpdateNOC (Operational Credentials cluster) |
| Sigma1BadDestinationIdTest (2860), RejectedSigma1WithLargeMRPIntervalsUsesDefaultConfig (2902) | ported | reliable NO_SHARED_TRUST_ROOTS retransmitted with the default MRP parameters |
| TCPConnectionClosedDuringSendSigma1 (3564) and the five other TCP tests (3609-3938) | not applicable | no TCP |

## TestDefaultSessionResumptionStorage.cpp and TestSimpleSessionResumptionStorage.cpp

`StoreResumption` keeps CHIP's layout (a state per peer, a link per resumption ID, an index in save
order) in a `storage.Store`; `NewMemoryResumption` is the same over `storage.Memory`. TestSave (29),
TestInPlaceSave (109), TestDelete (255), TestDeleteAll (315),
TestSaveIntoFullCacheWhenEvictionIndexWriteFails (450) and
TestSaveIntoFullCacheWhenEvictionDoesNotShrinkIndex (488) are ported with a store wrapper that fails
or drops index writes (CHIP's poison keys). TestLink (30), TestState (50) and TestIndex (82) are
partially ported: the same save, load and delete of each record, in our TLV records instead of
CHIP's storage format.

## Specification rules and negative cases (spec_test.go)

| Section | Test |
|---|---|
| D.4 the three encoding examples, both directions | TestSpecStatusReportExamples |
| 4.11.1.5 BUSY example `F4 01`; Table 19 general codes; D.3.1 | TestSpecBusyAndCodes |
| 4.14.1.2 opcodes, I flags, R flags, unsecured S/DSIZ, one exchange, PakeFinished; Session Encryption Keys, IDs, roles, attestation challenge, PASE context fields of 4.13.3.1 | TestSpecPASEFlow |
| 4.14.1.2 hasPBKDFParameters: no pbkdf_parameters in the response | TestSpecHasPBKDFParameters |
| 4.14.1.2 responder step 1: passcodeID != 0 gets INVALID_PARAMETER | TestSpecPasscodeID |
| 4.14.1.2 Pake2 step 3: wrong cB, INVALID_PARAMETER, no Pake3 | TestSpecWrongPasscode |
| 4.14.1.2 Pake3 step 1: wrong cA, INVALID_PARAMETER | TestSpecWrongCA |
| 3.9, 5.5 CM99 iteration and salt bounds; echoed initiatorRandom; responder session ID | TestSpecInitiatorChecksResponse |
| 4.14.1.2 no application data before PakeFinished | TestSpecNoDataBeforePakeFinished |
| 5.5.1 / CM100: 20 failed attempts end PASE | TestSpecFailedAttemptLimit |
| 4.11.1.5 BUSY: R flag clear, same Exchange ID, the wait | TestSpecBusy |
| 4.14.1.2 schemas: lengths, mandatory fields, tag order, ignored unknown tags, one anonymous structure | TestSpecDecoders |
| 4.13.1 SESSION_ACTIVE_INTERVAL written when a later tag is | TestSpecSessionParametersActiveIntervalPresent |
| 4.3.4 SII/SAI at most one hour: the peer's intervals are clamped before MRP (decoding keeps the raw value, as TestDecodeSessionParameters case 4 needs) | TestSpecRetryIntervalsClamped |
| malformed TLV in each message the device parses, a pA off the curve | TestPASEMalformed |
| replayed Pake1: the same datagram is a duplicate; a fresh copy fails the attempt | TestPASEReplayedPake1 |
| lost Pake2, retransmitted | TestPASELostPake2 |
| messages out of order | TestPASEUnexpectedOrder |
| responder and initiator timeouts | TestPASETimeouts |
| no PASE after success | TestPASEStopsAfterSuccess |
| 4.11.1.4 CloseSession after PASE: new exchange, no R flag, both sides remove the session | TestSpecCloseSessionAfterPASE |
| Secure Channel dispatch by first opcode; other status reports and unknown opcodes close nothing | TestDispatcherIgnoresOtherMessages |
| 4.14.2.3 I and R flags of the Sigma messages, one exchange | TestSpecCASEFlow |
| 4.14.2.6 S1RK and Resume1MIC by direct computation; KDF infos and nonces | TestSpecCASEKeySchedule |
| 4.14.2.3, 4.14.2.7 RCAC/ICAC/NOC hierarchy with CATs: node IDs, fabric, CATs on both sessions, encrypted both ways; resumed twice under new IDs, once from a store read back after a restart | TestCASEEndToEndWithResumption |
| 4.14.2.3 another root: NO_SHARED_TRUST_ROOTS; a NOC from another root refused in Sigma3 and in Sigma2 | TestCASEWrongRoot |
| 3.5.6 with the fabric policy: expired at Last Known Good Time, expired at a trusted time, not yet valid at Last Known Good Time (accepted) | TestCASEExpiredCertificate |
| 4.14.2.4 replayed Sigma1 refused; a duplicate datagram dropped | TestCASEReplayedSigma1 |
| malformed Sigma1, off-curve ephemeral key, session ID 0, malformed Sigma3 | TestCASEMalformed |
| responder (15 s) and initiator timeouts; the responder takes the next Sigma1 | TestCASETimeouts |
| CASE after PASE on one dispatcher | TestCASEAfterPASE |
| 4.14.2.3 SigmaFinished out of order is ignored | TestCASEUnexpectedSigmaFinishedIgnored |
| shared secret, IPK and session keys wiped, ephemeral key dropped | TestCASEWipesSecrets |
| 11.18.6.12 removing a fabric closes its sessions and ends resumption, also when the index is reused | TestCASERemoveFabricEndsResumption |
| a record left behind does not resume on a fabric that reused the index (responder and initiator) | TestCASEStaleRecordOnReusedIndex |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Unknown tags in PASE messages | spec 4.14.1.2: unknown context tags are ignored; CHIP reads the known tags with `Next(expectedTag)`, so an unknown tag between them fails | ignored anywhere; known tags must still come in increasing order ([tag-order]); duplicates, trailing data and a non-anonymous outer tag fail | spec |
| Concurrent PBKDFParamRequest | spec 4.11.1.5: responder MAY send BUSY; CHIP stops listening during an attempt (the second commissioner gets only an ack and times out) | BUSY with the time left in the current attempt (R flag clear), not counted as a failure | the second commissioner learns at once when to retry |
| What counts as a failed attempt (5.5.1) | CHIP: every `OnSessionEstablishmentError` (bad messages, wrong cA, peer status reports, timeouts, send failures) | the same; a message that is not PBKDFParamRequest opening an exchange is not an attempt; BUSY and a full session table are not counted | |
| Messages out of order | spec silent; CHIP fails the attempt without a status report | as CHIP | |
| Error reports | CHIP sends INVALID_PARAMETER for any parse or crypto failure, best effort | as CHIP; a failure to send PakeFinished fails the attempt (Msg3StatusReportSendFailure) | |
| After success | spec 5.5.1: no more PASE once commissioned; CHIP's CommissioningWindowManager stops listening when PASE succeeds | the responder removes its PBKDFParamRequest route from the `Dispatcher`; Sigma1 and CloseSession stay routed; the node opens a new responder if commissioning fails | |
| Timeouts | spec: none for PASE itself; CHIP: 60 s per attempt on the device (CommissioningWindowManager.cpp:234), response timeouts of 2 s / 30 s plus MRP time on the initiator (PASESession.cpp:114-115) | device 60 s per attempt; commissioner 30 s per step (MRP retransmissions fit inside) | |
| Session parameter encoding | CHIP writes MRP, revisions and max paths always | writes the fields that are set; `DefaultSessionParameters` sets MRP only. The node fills the revision fields when the Interaction Model exists | we do not claim revisions we do not implement |
| PBKDF and SPAKE2+ cost | design decision 1 allows a worker | computed inline on the loop (1000 iterations ≈ a few ms; 100000 iterations would block the loop) | move to a worker with the node loop |
| Secrets | | `Ke` and derived keys zeroed after use, `w0`/`w1` zeroed after `NewProver`, keys zeroed by `session.Activate`; the device's verifier belongs to the caller | the expanded AES keys inside `crypto/aes` cannot be wiped |

### CASE

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Resumed session keys (4.14.2.6) | spec: salt initiatorRandom \|\| ResumptionID, "the new identifier for this session", which the responder picks; CHIP (`DeriveSecureSession`) uses the resumption ID of Sigma1, the previous one, on both sides | as CHIP: **interop over security, on purpose**. The keys then depend only on the stored secret and the initiator's message, with no fresh input from the responder: replaying a recorded Sigma1-with-resumption (after a restart, past the replay memory) makes the responder derive the same keys as the recorded session. The attacker still lacks the secret, so it cannot read or forge traffic, but the responder's counters restart under old keys. The spec's rule would prevent that; revisit when CHIP changes | S2RK uses the new ID in both |
| Resume1MIC nonce | the spec's comment says "NCASE_SigmaR1" (and R2), the bytes spell NCASE_SigmaS1 / S2 | the bytes, as CHIP | |
| Validity policy | spec 3.5.6; CHIP's default policy accepts a certificate expired at Last Known Good Time | `fabric.Table.VerifyOptions`: trusted time checks both bounds, else Last Known Good Time checks expiry (review note b) | spec, literally |
| Identity | | the peer chain is anchored at the fabric's stored RCAC; fabric and node IDs come from the verified NOC; certificate bytes are never compared (review note c) | |
| Concurrent Sigma1 | spec 4.11.1.5: MAY send BUSY; CHIP's CASEServer: one handshake, BUSY with the Sigma2 timeout or 5 s | one attempt at a time, BUSY with the time left in it (R flag clear) | |
| Replay | spec 4.14.2.4: a node MAY remember destination identifiers; CHIP does not | the last 64 initiatorRandoms of matched Sigma1s are refused with INVALID_PARAMETER | a recorded Sigma1 would otherwise hold the single attempt slot again and again |
| Remaining exposure | CHIP: one handshake at a time, 30 s plus MRP time per attempt | one recorded Sigma1 still holds the slot for 15 s the first time it is replayed, and again after every restart (the replay memory is not persisted); many recorded Sigma1s hold it for 15 s each. Same exposure as CHIP, shorter | persisting the memory or several slots would trade it against flash wear or memory |
| Peer session parameters | CHIP applies them only to a Sigma1 it accepts (RejectedSigma1WithLargeMRPIntervals) | as CHIP: after a destination or resumption match | a rejected Sigma1 cannot slow the retransmission of its report |
| Initiator session ID 0 | CHIP's parser accepts it | refused with INVALID_PARAMETER after the destination check (4.13.2.4: 0 is never a session ID) | |
| Unknown tags | spec: ignored; CHIP: tolerated after the known ones | ignored anywhere, known tags in order (as PASE) | |
| SigmaFinished out of order | spec: ignored | ignored on both sides | |
| Resumption store failures | CHIP logs a failed save | ignored: the session stands, it just cannot be resumed | |
| Timeouts | spec: none; CHIP: the responder waits 30 s (kExpectedHighProcessingTime, CASESession.cpp:154) plus MRP time for Sigma3 | responder 15 s per attempt from Sigma1 (`DefaultCASEResponderTimeout`, configurable), enough for MRP retransmissions of Sigma2 and a controller's chain check and signature; initiator 30 s per step | review item 3: limits how long a recorded Sigma1 holds the slot |
| Fabric removal | 11.18.6.12; CHIP's FabricTable delegates drop sessions and resumption records | the responder registers `fabric.Table.OnRemove`: the fabric's sessions close, an attempt on it fails, its resumption records go. Records also store the root public key and fabric ID and only resume on that fabric, so a record left behind cannot resume on a fabric that reused the index (review item 1) | |
| Cost | design decision 1 allows a worker | ECDH, ECDSA sign and two chain validations inline on the loop (a few ms on a Pi) | move to a worker with the node loop |
| Secrets | | ECDH shared secret, IPK copy, S2K/S3K/S1RK/S2RK and session keys wiped after use; ephemeral private keys dropped (crypto/ecdh cannot wipe them); resumption records keep the shared secret, in a 0600 file with `storage.File` | |

## Requirements on the node

- The 20-failure limit (5.5.1, CM100) is counted per `Responder`. When the node opens a new
  responder within the same commissioning window (e.g. after `Close`), it must carry the count of
  the old one (`Failures`) and stop once the total reaches 20; only a new commissioning window may
  reset it.

## Not covered yet

- MCSP, ICD Check-In.
- CASE: per-fabric session minimum (4.14.2.8) and CloseSession on eviction; CASE against chip-tool
  needs the commissioning clusters (see `contract/README.md`).
- Commissioning window lifecycle beyond the 20-failure limit (opening, closing on timeout, fail-safe
  after PASE): node layer.
- Interop with chip-tool: see `contract/pase/README.md`.

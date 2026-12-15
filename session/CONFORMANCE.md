# session conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/transport/tests/TestSessionManager.cpp` (15 tests)
- `src/transport/tests/TestSecureSession.cpp` (3 tests)
- `src/transport/tests/TestSecureSessionTable.cpp` (1 test)
- `src/transport/tests/TestSessionManagerDispatch.cpp`: the PASE part of `TestSessionManagerDispatch`
  and the three peer-address tests (the group parts stay with `message` and later group sessions)
- `src/crypto/tests/TestSessionKeystore.cpp` (3 tests)
- `src/messaging/tests/TestReliableMessageProtocol.cpp`: CheckUnencryptedMessageReceiveFailure,
  left "not portable yet" by `exchange`

and Matter Core Specification 1.6.1, sections 4.6.7, 4.7, 4.11.1.1, 4.13, 4.14.1.2 (numbers and
rules cited, no text).

Run them with `go test ./session -v`; CHIP ports are `TestCHIP*` in `chip_test.go`, spec rules
`TestSpec*` in `spec_test.go`. Two nodes run on `transport.Network` with `clock.Fake`
(`harness_test.go`); `inject` is CHIP's `InjectPaseSessionWithTestKey` (SessionManager.cpp:698):
keys from `CHIP_CONFIG_TEST_SHARED_SECRET_VALUE` with its NUL (32 bytes), the peer's counter at 0.

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestSessionManager.cpp | 15 | 6 | 2 | 7 |
| TestSecureSession.cpp | 3 | 0 | 3 | 0 |
| TestSecureSessionTable.cpp | 1 | 0 | 1 | 0 |
| TestSessionManagerDispatch.cpp (unicast part) | 4 | 3 | 1 | 0 |
| TestSessionKeystore.cpp | 3 | 1 | 0 | 2 |
| TestReliableMessageProtocol.cpp:619 | 1 | 1 | 0 | 0 |

All ported cases pass. Fuzz target: `FuzzReceive` (arbitrary datagrams, each delivered twice, to a
node with an active PASE session, the dispatch test's session 0x0bb8, an initiator unsecured context
and Secure Channel accepted; no panic, the unsecured table stays within its cap).

## TestSessionManager.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CheckSimpleInitTest (138) | ported | |
| CheckMessageOverPaseTest (152) | partially ported | message over PASE; the largest message that fits 4.4.4 over IPv6 arrives, one byte more fails with `transport.ErrTooLarge`. CHIP's limit is its packet buffer (`kMaxAppMessageLen`), ours the spec's 1280 bytes; the subject descriptor check is IM |
| SendEncryptedPacketTest (259) | ported | `SetCounter(1)` is `NewReception(1)` |
| SendBadEncryptedPacketTest (348) | ported | changed counter: MIC fails; session ID 3: unknown |
| SendPacketWithOldCounterTest (475), SendPacketWithTooOldCounterTest (578) | ported | the replay reaches the exchange layer marked duplicate (it may need an ack) and is not delivered |
| SessionAllocationTest (697) | ported | consecutive IDs, 0 skipped at the wrap, a second manager starts elsewhere, held IDs never reused across the whole space |
| SessionCounterExhaustedTest (827) | partially ported | `message.Counter` has no setter, so a stand-in counter at 0xFFFFFFFF; the counter itself is tested in `message` (TestSpecCounterRollover) |
| SessionShiftingTest (902), HangNotificationWithHolderChanges (1006), ReleaseRefusesNewHolders (1103), TestFindSecureSessionForNode (1164) | not portable yet | CHIP's session holders and CASE sessions per node; with CASE |
| TestMessageStats (1213) | not applicable | CHIP's counters |
| GetMaxAppMessageLenTest (1299), AdvertisedMaxTCPPayloadSizeIsReceivable (1454) | not portable yet | TCP |

## TestSecureSession.cpp

SecureChannelInitTest (39), SecureChannelEncryptTest (71), SecureChannelDecryptTest (112):
partially ported as `TestCHIPSecureChannel`: keys from an ECDH secret with salt "Test Salt", an
inactive session cannot seal, a second `Activate` is refused, the responder opens what the
initiator sealed. CHIP's null-pointer argument cases have no Go equivalent.

## TestSecureSessionTable.cpp

ValidateSessionSorting (455): partially ported. Without fabrics only the two cases with no eviction
hint apply (lines 405-422, 425-446): the least recently used active session is evicted, an
establishing one never. The fabric-balancing cases come with CASE.

## TestSessionManagerDispatch.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestSessionManagerDispatch (581), PASE entries (105-238) | partially ported | the five PASE wire messages into a responder session 0x0bb8: two delivered with their payloads, two wrong MICs and the privacy one dropped. The vector's `encryptKey` is the test secret's I2R key (TestCHIPTestKeyIsVectorKey). Group entries: `message` package, and later group sessions |
| TestUndecryptableMessageDoesNotRebindPeerAddress (839), TestReplayedMessageDoesNotRebindPeerAddress (913), TestAcceptedMessageFromNewAddressRebindsPeerAddress (946) | ported | |

## TestSessionKeystore.cpp

TestDeriveSessionKeys (176): ported (keys from the vector's comment and its AES-CTR outputs through
`mcrypto.PrivacyEncrypt`). TestBasicImport (118) and TestDeriveKey (154) test CHIP's keystore
abstraction; their CCM and HKDF vectors already run in `mcrypto`.

## Specification rules (spec_test.go)

| Section | Test |
|---|---|
| 4.13.2.1 ephemeral ID random, in the Operational Node ID range (2.5.5, Table 4), unique | TestSpecEphemeralNodeID |
| 4.14.1.2 unsecured message format; 4.13.2.1 matching and responder creation, discard rules | TestSpecUnsecuredFormatAndMatching |
| 4.6.7 step 1.c.ii with 4.6.5.4, then 4.6.5.3 | TestSpecUnencryptedReceptionInit |
| 4.13.2 allowed unencrypted messages; 4.14.1.2 PASE/CASE only unencrypted | TestSpecEncryptionRules |
| 4.7.2 step 2.a.i unknown session; 4.13.3 only active sessions | TestSpecSecureLookup |
| 4.14.1.2 I2R/R2I by role; 4.8.1.1 nonce node | TestSpecKeysAndNonce |
| 4.14.1.2 peer max 0 after establishment; 4.6.1.1 first counter | TestSpecCountersAtActivation |
| 4.13.3.1 items 13-15 timestamps and PeerActiveMode | TestSpecPeerActiveMode |
| 4.11.1.1 eviction when the table is full | TestSpecEvictionWhenFull |
| 4.14.2.7 CASE context: peer node, fabric index, CATs; none for PASE | TestSpecCASEContext |
| 11.18.6.12 removing a fabric closes its sessions only; `OnClose` hears each closed session once (subscriptions end with it) | TestSpecCloseFabric |
| 11.18.6.8 step 10.a a PASE session takes the fabric AddNOC added over it, once; 11.10.7.2.2 step 2, 11.10.7.6 step 4 all PASE sessions closed | TestSpecBindFabricAndClosePASE |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Unencrypted reception state | spec 4.6.7 step 1.c.ii + 4.6.5.4: created from the first message, bitmap all ones; CHIP trusts the first counter with a cleared bitmap | spec: the first message is accepted and sets `NewReception(counter)` | a counter just below the first one is a duplicate here, new in CHIP; a peer only goes backwards after a reboot, and that lands behind the window, which 4.6.5.3 accepts |
| Order on receive | spec 4.7.2: security processing, then counters (4.6.7); CHIP the same | decrypt, decode the protocol header, `CheckUnicast`, then `CommitUnicast` only for a new counter | the check is read-only, so a forged message can never move the window |
| Privacy flag on unicast messages | spec 4.9 allows it; CHIP drops it (SessionManager.cpp, "Dropping secure unicast message with privacy flag set") | dropped (`ErrPrivacy`), unsecured too | nobody sends it; PASE vector line 213 is dropped either way |
| Unsecured messages with both or neither node ID | spec 4.13.2.1: find by ephemeral ID, else create if Source, else discard; 4.14.1.2 fixes S/DSIZ | discarded, as CHIP | an initiator never sends a destination, a responder never a source |
| Which unencrypted messages pass | spec 4.13.2: CASE, PASE, UDC, Secure Channel status reports; CHIP's `SessionEstablishmentExchangeDispatch` the same minus UDC | spec, plus the MRP standalone ack (needed by MRP on these exchanges) | CHIP lists the ack too |
| Peer address | spec silent | moves only on a new authenticated message (CHIP's rule); unsecured contexts only on a new (non-duplicate) message | a replayed datagram cannot redirect replies |
| Table limits | spec: none for unsecured; 4.11.1.1 eviction by SessionTimestamp; CHIP pools of 4 unsecured and `MAX_FABRICS*3+2` secure | `MaxUnsecured` 16 (least recently active evicted among those without an open exchange or a `Retain` pin, as CHIP evicts only unreferenced ones; otherwise the new message is dropped), `MaxSecure` 32 (least recently used active evicted; establishing sessions kept, `ErrTooManySessions` if all are) | bounded memory under spoofed traffic |
| CloseSession on eviction | 4.11.1.1 step 2.a sends StatusReport CLOSE_SESSION | not sent yet | the status report lives in `securechannel`, above this package; with CASE |
| Key wiping | | `Activate` zeroes the key slices it was given and keeps only the AEADs; `Close` zeroes the attestation challenge | the expanded AES key inside `crypto/aes` cannot be wiped from Go |

## Not covered yet

- Group sessions (4.15, 4.16): group messages are dropped with `ErrGroupUnsupported`.
- Per-fabric session bookkeeping (4.14.2.8 minimum sessions per fabric, CHIP's fabric-balanced
  eviction). Resumption records live in `securechannel`; CloseSession is sent and handled there.
- MCSP (4.18) and the C flag beyond passing it to the exchange layer.
- Closing a session does not close its exchanges: their sends fail with `ErrClosed` until MRP gives up.

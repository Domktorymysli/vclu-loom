# message conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/transport/raw/tests/TestMessageHeader.cpp`: message and protocol headers
- `src/transport/tests/TestPeerMessageCounter.cpp`: duplicate detection window
- `src/transport/tests/TestGroupMessageCounter.cpp`: group counters (counter part only)
- `src/transport/tests/TestCryptoContext.cpp`: privacy nonce
- `src/transport/tests/TestSessionManagerDispatch.cpp`: the `theMessageTestVector` messages
  (plain, encrypted and obfuscated bytes with their keys)

and Matter Core Specification 1.6.1, sections 4.4, 4.6, 4.8, 4.9 (numbers and rules cited, no text).

Run them with `go test ./message -v`; the CHIP ports are `TestCHIP*` in `chip_test.go`, the spec
rules `TestSpec*` in `spec_test.go`. Every case names its file and line or section.

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet |
|---|---|---|---|---|
| TestMessageHeader.cpp | 10 | 6 | 4 | 0 |
| TestPeerMessageCounter.cpp | 10 | 10 | 0 | 0 |
| TestGroupMessageCounter.cpp | 13 | 0 | 2 | 11 |
| TestCryptoContext.cpp | 1 | 1 | 0 | 0 |
| TestSessionManagerDispatch.cpp | 10 | 0 | 2 | 8 |

All ported cases pass. Fuzz targets: `FuzzDecodeHeader`, `FuzzDecodeProtocolHeader` (no panic,
decode-encode round trip), `FuzzDeobfuscate` (no panic, obfuscate undoes it), `FuzzOpen` (no panic
on the whole receive path), `FuzzReception` (differential against a literal model of 4.6.5.2/4.6.5.3).

## TestMessageHeader.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestPacketHeaderInitialState (39) | ported | the zero `Header` |
| TestPayloadHeaderInitialState (54) | partially ported | opcode and exchange ID; CHIP's `Protocols::NotSpecified` has no equivalent (our zero value is Secure Channel) |
| TestMaxEncodedSizesMatchEncoder (65) | ported | 24 and 12 bytes; with Message/Secured Extensions there is no fixed maximum |
| TestPacketHeaderEncodeDecode (85) | ported | incl. both destinations refused (172), group and MCSP headers |
| TestPayloadHeaderEncodeDecode (203) | partially ported | the vendor-0 cases; CHIP's `VendorId::NotSpecified` (0xFFFF) is just another vendor here |
| TestPacketHeaderEncodeDecodeBounds (243) | partially ported | decode from every short length fails; `Append` grows its buffer, so the short-buffer encode cases do not apply |
| TestPayloadHeaderEncodeDecodeBounds (318) | partially ported | decode side, as above |
| TestSpecComplianceEncode (400) | ported | byte for byte |
| TestSpecComplianceDecode (425) | ported | |
| TestMsgExtensionsDecode (537) | ported | header and protocol header lengths; also re-encoded byte for byte |

## TestPeerMessageCounter.cpp

All ten ported (lines 39, 79, 118, 163, 180, 250, 315, 355, 396, 444). CHIP's `PeerMessageCounter`
starts "not synced" and trusts the first group or unencrypted counter with a cleared window
(`SetCounter`); the tests do that with `TrustFirst`. The unicast tests start from
`NewReception(0)` (session establishment sets the peer's max to 0, spec 4.14.1.2 and 4.14.2.3); at max 0
the all-ones bitmap of 4.6.5.4 and CHIP's cleared one accept the same counters.

## TestGroupMessageCounter.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CounterCommitRolloverTest (252) | partially ported | the counter checks; the peer table is the session layer's |
| CounterTrustFirstTest (278) | partially ported | as above |
| AddPeerTest, RemovePeerTest, PeerRetrievalTest, ReorderPeerRemovalTest, ReorderFabricRemovalTest, MultipleEvictionsTest, KeySetIsolationAndRemovalTest, FairShareEvictionTieBreakTest, RemovePeerIsolatesKeySetTest (124-745) | not portable yet | group peer table per fabric and key set: session layer |
| GroupMessageCounterTest (504) | not portable yet | persisted group counters need `storage` |

## TestCryptoContext.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestBuildPrivacyNonce (51) | ported | the vector is also the example of spec 4.9.2 |

## TestSessionManagerDispatch.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestSessionManagerDispatch (581) | partially ported | every vector of `theMessageTestVector` (lines 106-384) at the message layer: operational group key from the epoch key (4.17.2), Privacy Key (4.9.1), nonce, privacy nonce, `Seal` + `Obfuscate` give the wire bytes, `Deobfuscate` + `Open` give the payload, wrong MICs fail, the replayed group message is a duplicate under trust-first. Session lookup and dispatch belong to the session layer |
| TestGroupIncomingPrivacyBoundsCheck (748) | partially ported | a message cut to 1 byte and the 16-byte vector (384) are refused by `Deobfuscate` |
| TestGroupPrepareMessagePrivacy (685), TestGroupPrepareMessageChainedBufferFailure (799), TestUndecryptableMessageDoesNotRebindPeerAddress (839), TestReplayedMessageDoesNotRebindPeerAddress (913), TestAcceptedMessageFromNewAddressRebindsPeerAddress (946), TestGroupKeySetCounterIsolation (1091), TestGroupKeySetEvictionIsolation (1133), TestGroupSharedKeySetCounterAndRotation (1179) | not portable yet | session manager, fabric table and group data provider |

Two things about the vectors, found while porting:

- The `nonce` field of lines 308 and 343 (private group messages) lacks the P flag. The CHIP test
  never reads that field; its code (`BuildNonce` with `GetSecurityFlags()`, SessionManager.cpp:266)
  and spec 4.8.1.1 include the flag, and the encrypted bytes reproduce only with it.
- Line 213 (PASE message with the P flag) was obfuscated with the Encryption Key itself rather than
  the Privacy Key of 4.9.1. CHIP drops it before privacy processing (privacy only for group
  sessions). We reproduce its bytes with the Encryption Key and check that with the 4.9.1 Privacy Key
  the MIC fails, so it is dropped either way.

## Specification rules (spec_test.go)

| Section | Test |
|---|---|
| 4.4.1.1, 4.4.1.3 reserved version, DSIZ, session type; reserved bits ignored; empty MX | TestSpecHeaderReserved |
| 4.4.3.1, 4.4.3.5, 4.4.3.6 exchange flags, vendor, ack counter | TestSpecProtocolHeader |
| 4.6.1.1, 4.6.6 initial value Crypto_DRBG(28) + 1, incremented before use | TestSpecCounterInitialization |
| Table 16, 4.6.2 rollover of global counters, none for sessions | TestSpecCounterRollover |
| 4.6.5.4 bitmap all ones; 4.18.4 trust-first cleared | TestSpecReceptionInitialization |
| 4.6.5.2.1, 4.6.5.2.2 unicast and group windows | TestSpecReceptionEncrypted |
| 4.6.5.3 unencrypted rollback and wrap | TestSpecReceptionUnencrypted |
| 4.8.1.1 nonce (Table 17) | TestSpecNonce |
| 4.9.2 privacy nonce example | TestSpecPrivacyNonceExample |
| 4.9.3 obfuscated span | TestSpecPrivacyRegion |
| 4.8.2, 4.8.3 header as AAD | TestSpecSealOpen |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| First message counter | both pre-increment (4.6.6 step 2). The spec stores the initial value Crypto_DRBG(28) + 1, in [1, 2^28], so the first message carries [2, 2^28+1]; CHIP stores the predecessor, `GetRandU32() & 0x0FFFFFFF` in [0, 2^28-1] (MessageCounter.h:57, 65, 90), so its first message carries [1, 2^28] | spec, literally | interop-neutral; any start above the peer's 0 works |
| Session counter at 0xFFFFFFFF | spec 4.6.6 step 3.a: the wrap to 0 is sent as a final message, then the key expires; CHIP refuses (`CHIP_ERROR_MESSAGE_COUNTER_EXHAUSTED`) | `ErrCounterExhausted`, as CHIP | a unicast counter 0 is a duplicate at the receiver (4.6.5.2.1), so the final message could never arrive |
| Unencrypted reception state | spec 4.6.7 step 1.c.ii + 4.6.5.4: created from the first message with the bitmap all ones; CHIP trusts it with a cleared bitmap | both offered (`NewReception`, `TrustFirst`); the session layer picks | decided with the unsecured session; difference: an earlier counter just below the first one |
| Group ID destination in a unicast session | spec silent; CHIP refuses on decode | refused on decode and encode | encode and decode stay symmetric |
| Privacy on unicast sessions | spec 4.9 does not restrict it; CHIP applies it to group sessions only | the functions work on any secured message | the policy belongs to the session layer |

## Not covered yet

- Group peer tables, MCSP and persisted group counters: session layer and `storage`.
- Check-In counter (4.6.3): with the ICD Check-In protocol.
- Message size limit of 4.4.4 (1280 bytes over UDP): enforced by `transport`.

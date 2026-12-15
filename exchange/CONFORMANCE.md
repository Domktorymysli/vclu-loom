# exchange conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/messaging/tests/TestReliableMessageProtocol.cpp` (29 tests)
- `src/messaging/tests/TestExchangeMgr.cpp` (7 tests), `src/messaging/tests/TestExchange.cpp` (2 tests)

and Matter Core Specification 1.6.1, sections 4.10, 4.12, 4.13.1 (numbers and rules cited, no text).

Run them with `go test ./exchange -v`; CHIP ports are `TestCHIP*` in `chip_test.go`, spec rules
`TestSpec*` in `spec_test.go`. CHIP's tests run on a real clock with a loopback transport and
tolerances; here two nodes run on `transport.Network` with `clock.Fake` and fixed jitter, so the
timing assertions are exact. The session under the exchanges is a test stand-in (`harness_test.go`:
framing with `message.Header`, counters with `message.Counter`, duplicates with `message.Reception`)
until the session layer exists.

CHIP's tests "drop an ack" by taking the pending acknowledgement without sending it. The spec has no
such step, so the ports send the ack and lose it on the network; message counts that include that
lost ack are one higher than CHIP's and say so in a comment.

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestReliableMessageProtocol.cpp | 29 | 17 | 5 | 7 |
| TestExchangeMgr.cpp | 7 | 1 | 2 | 4 |
| TestExchange.cpp | 2 | 1 | 0 | 1 |

All ported cases pass. Fuzz target: `FuzzReceive` (arbitrary protocol headers, duplicate/group/control
flags, sends, closes and time; never panics, and once everything is closed no exchange or timer remains).

## TestReliableMessageProtocol.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CheckAddClearRetrans (355) | partially ported | the table gains an entry on a reliable send and loses it on the ack; CHIP's direct table API has no equivalent |
| CheckResendApplicationMessage (402) | ported | four losses, then delivered; each timeout equals the vector's lower bound exactly (330, 330, 528, 844.8 ms) |
| CheckCloseExchangeAndResendApplicationMessage (518) | ported | a closed exchange keeps retransmitting, then goes away |
| CheckFailedMessageRetainOnSend (576) | partially ported | CHIP's dispatch that forbids MRP becomes `NoAckRequest` |
| CheckUnencryptedMessageReceiveFailure (619) | not portable yet | "encryption required" is a session-layer dispatch check |
| CheckResendApplicationMessageWithPeerExchange (656) | ported | |
| CheckDuplicateMessageClosedExchange (714) | ported | the duplicate is acknowledged by an ephemeral exchange (4.10.5.2) |
| CheckDuplicateOldMessageClosedExchange (779) | ported | 34 newer messages push the original out of the counter window first |
| CheckResendSessionEstablishmentMessageWithPeerExchange (874) | ported | unsecured session, unencrypted duplicate rule |
| CheckDuplicateMessage (930) | ported | |
| CheckReceiveAfterStandaloneAck (998) | ported | CHIP calls `SendStandaloneAckMessage`; here the 200 ms timer sends it |
| CheckPiggybackAfterPiggyback (1084) | ported, one deliberate difference | line 1199, see below |
| CheckSendUnsolicitedStandaloneAckMessage (1211) | ported | |
| CheckSendStandaloneAckMessage (1258) | not applicable | no public "send a standalone ack now" call; acks go out by the 4.12.5.2.2 rules |
| CheckMessageAfterClosed (1276) | ported | |
| CheckLostResponseWithPiggyback (1397) | ported | CHIP's "4 or 6 messages, depending on how long we slept" is exactly 4 |
| CheckIsPeerActiveNotInitiator (1545) | ported | |
| CheckICDPeerRetxUsesIdleBackoffAfterSATExpiry (1753) | ported | |
| CheckICDPeerRetxUsesActiveBackoffWithinSATWindow (1854) | ported | |
| CheckPeerRetxUsesIdleBackoffWhenNoMessagesReceived (1948) | ported | |
| CheckLostStandaloneAck (2025) | ported | |
| CheckGetBackoff (2147) | ported | every vector at 256 jitter values |
| CheckGetBackoffAdditionalTime (2152) | ported | `Config.BackoffExtra`, also checked on a live retransmission |
| CheckApplicationResponseDelayed (2157) | partially ported | the MRP part: the sender gives up after 5 transmissions and is told, the late response still arrives; CHIP's CASE-session defunct marking is session layer |
| CheckApplicationResponseNeverComes (2320) | not portable yet | response timeouts and defunct sessions (exchange response timer, session layer) |
| CheckReliableMessageAnalyticsFor* (2445, 2591, 2733, 2777) | not applicable | CHIP's analytics delegate |

## TestExchangeMgr.cpp and TestExchange.cpp

| Test (line) | Status | Notes |
|---|---|---|
| CheckNewContextTest (113) | ported | role, session, delegate, consecutive IDs |
| CheckUmhRegistrationTest (214) | partially ported | registration is per protocol (4.10.3.1); CHIP's per-message-type variant has no equivalent |
| CheckExchangeMessages (242) | partially ported | unregistered protocol not delivered, registered delivered; per protocol, not per type |
| CheckSessionExpirationBasics (135), CheckSessionExpirationTimeout (166), CheckSessionExpirationDuringTimeout (186) | not portable yet | session expiry and response timeouts |
| CheckUmhEncryptionMismatchCleanup (325) | not portable yet | session-layer encryption check |
| TestExchange CheckBasicMessageRoundTrip (161) | ported | |
| TestExchange CheckBasicExchangeMessageDispatch (177) | not applicable | CHIP's per-delegate `MessagePermitted` filter |

## Specification rules (spec_test.go)

| Section | Test |
|---|---|
| Table 21 (4.12.2.1): all ten per-transmission and cumulative times, min and max jitter, within the table's rounding | TestSpecTable21 |
| Table 22, Table 23 constants and defaults | TestSpecConstants |
| 4.12.2.1 base interval: active vs idle by PeerActiveMode, times MRP_BACKOFF_MARGIN | TestSpecBaseInterval |
| 4.10.2 random first Exchange ID, then +1 with wrap | TestSpecExchangeID |
| 4.10.4 I flag; 4.12.7.1 standalone ack format; 4.12.5.2.2 200 ms timer | TestSpecFlagsAndStandaloneAck |
| 4.12.5.2.2 step 1.b.i a second pending ack flushes the first | TestSpecSecondPendingAck |
| 4.10 no send while a reliable message is pending; none after close | TestSpecSendStates |
| 4.12.2, 4.12.6.1 MRP_MAX_TRANSMISSIONS, sender-chosen, application notified | TestSpecMaxTransmissions |
| 4.10.5.1 matching by session, ID and role; 4.10.5.2 unsolicited and ephemeral exchanges | TestSpecUnsolicited |
| 4.12.5.2 step 1 no MRP flags on group data messages | TestSpecGroupReliability |
| 4.10.5.3 close: flush the ack, wait for the retransmission | TestSpecClose |

## Deliberate choices and differences

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Ack counter after a piggyback | spec 4.12.5.1.1 step 2.b: a non-standalone message that carries the ack removes the entry; CHIP keeps the counter "valid" and piggybacks it on every later message of the exchange (CheckPiggybackAfterPiggyback line 1199 expects that) | spec | the stale counter matches nothing at the peer; no interop effect either way |
| MRP_BACKOFF_MARGIN, jitter | 1.1 and random(0,1); CHIP uses 1127/1024 and 256 jitter steps | 1.1 exactly, 65536 jitter steps, exact rational arithmetic | inside every CHIP bound; Table 21 reproduced |
| Backoff exponent | spec: no cap; CHIP caps at 4 | cap at 4, as CHIP | unreachable with MRP_MAX_TRANSMISSIONS 5; needed for CHIP's vectors with 6 prior sends |
| Base interval | spec 4.12.2.1: the first message of an exchange "according to the idle state of the peer", later ones SHOULD use the active state; CHIP evaluates PeerActiveMode at every (re)transmission | as CHIP | the spec sentence is ambiguous (idle interval always, or "whether the peer is idle"); CHIP's reading is what the ICD tests check |
| Exchange lifetime | CHIP closes an exchange by itself after a send that expects no response or a receive the delegate does not keep | the application calls `Close` | no hidden state; the ports call `Close` where CHIP would |
| Response timeouts | CHIP's ExchangeContext has them | not here | the Interaction Model layer owns them |
| Exchange limit | spec: none; CHIP: `CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS` (16 by default) | `Config.MaxExchanges`, default 64; past it unsolicited messages take the ephemeral ack-and-drop path and `NewExchange` returns `ErrTooManyExchanges` (TestMaxExchanges) | a peer could otherwise open 65536 exchanges per session; MRP deadlines sit in a heap, so timer work is O(log n) per event |
| Exchanges per session | spec: none; CHIP: none | `Config.MaxPerSession`, default 8 responder exchanges per session; past it unsolicited messages are acknowledged and dropped (TestMaxPerSession) | one peer cannot take the whole pool and lock others (CASE) out |
| Transmit error | spec 4.12.5.1 step 3: fatal errors notify, others retry | first attempt: error returned, nothing retained, the piggybacked ack stays pending (TestSpecPiggybackSurvivesFailedTransmit); later attempts: counted as sent | the caller learns at once; retries cannot be told apart from loss anyway |

## Not covered yet

- Group and MCSP sending (no group session yet); receiving already drops MRP flags on group data messages.
- TCP and BTP, where the R flag is not set (4.12.4).
- ICD sender behaviour beyond `BackoffExtra` (4.12.2.1 re-resolution of the peer through Operational Discovery).
- The secure-channel status reports (`src/protocols/secure_channel/tests/TestStatusReport.cpp`) belong to `securechannel`.

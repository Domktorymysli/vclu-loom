# im conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`:

- `src/app/tests/TestMessageDef.cpp` (51 tests), vendored in `third_party/connectedhomeip/im-tests/` with the two below
- `src/app/tests/TestStatusIB.cpp` (4 tests), `src/app/tests/TestStatusResponseMessage.cpp` (2 tests)
- `src/app/tests/TestAttributePathExpandIterator.cpp` (8 tests) over the mock node of
  `src/app/util/mock/attribute-storage.cpp`, `src/app/tests/TestTimedHandler.cpp` (5 tests), both vendored
- `src/app/tests/TestReadInteraction.cpp` (137 tests), `TestCommandInteraction.cpp` (71),
  `TestWriteInteraction.cpp` (37): the server-side cases below, cited by line (not vendored, 470 KB)
- `src/app/tests/TestEventLogging.cpp` (2 tests), `TestEventLoggingNoUTCTime.cpp` (2),
  `TestEventPathParams.cpp` (8), `TestReportingEngine.cpp` (7), `TestReportScheduler.cpp` (7), cited by line

and Matter Core Specification 1.6.1: 2.11.2, 7.7.1, 7.10.3, 7.14, 8.1.1, 8.4, 8.5, 8.6, 8.10.1, 10.2,
10.6, 10.7 (numbers, schemas and the 10.6.2.5 path examples cited, no text).

Run them with `go test ./im -v`: CHIP ports are `TestCHIP*`, spec rules `TestSpec*`, whole-stack
cases `TestStack*` (a device and a client with a real PASE session on `internal/stacktest`, fake
clock, in-memory network). Fuzz targets: `FuzzDecode` (every message decoder on one input; whatever
decodes re-encodes to the same value), `FuzzServer` (arbitrary Read, Write and Invoke requests
against a mock data model: no panic, every report chunk within `MaxPayload` and decodable),
`FuzzDeferredInvoke` (deferred invokes over a real exchange: completions, failures, timeouts, closes, lost packets and shutdown in any order; caps hold and nothing is left), `FuzzSubscribe` (arbitrary Subscribe Requests over the network, then changes, events, time and
arbitrary answers to the reports: no panic, every report decodes, the table stays bounded).

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestMessageDef.cpp | 51 | 39 | 2 | 10 |
| TestStatusIB.cpp | 4 | 3 | 1 | 0 |
| TestStatusResponseMessage.cpp | 2 | 2 | 0 | 0 |
| TestAttributePathExpandIterator.cpp | 8 | 8 | 0 | 0 |
| TestTimedHandler.cpp | 5 | 5 | 0 | 0 |
| TestReadInteraction.cpp | 137 | 20 | 3 | 114 |
| TestEventLogging.cpp, TestEventLoggingNoUTCTime.cpp | 4 | 4 | 0 | 0 |
| TestEventPathParams.cpp | 8 | 8 | 0 | 0 |
| TestReportingEngine.cpp | 7 | 2 | 0 | 5 |
| TestReportScheduler.cpp | 7 | 0 | 1 | 6 |
| TestCommandInteraction.cpp | 71 | 6 | 0 | 65 |
| TestWriteInteraction.cpp | 37 | 0 | 0 | 37 |

All ported cases pass. One TestReadInteraction case is ported with the spec's expectation where CHIP
differs (see Deliberate choices); it is counted under "not applicable".

## TestMessageDef.cpp

CHIP builds each message with its builders and checks the fields with its parsers; here the same
values are encoded with our codec and decoded back (`msgdef_test.go`, values from the `Build*`
functions at lines 84-1311).

| Test (line) | Status | Notes |
|---|---|---|
| TestStatusIB (1721), TestClusterPathIB (1420), TestDataVersionFilterIB (1329), TestEventFilter (1374), TestAttributePath (1442), TestEventPath (1489), TestCommandPathIB (1538), TestEventDataIB (1563), TestEventStatusIB (1745), TestEventReportIB (1587), TestAttributeStatusIB (1769), TestAttributeDataIB (1815), TestAttributeReportIB (1654), TestCommandDataIB (1860), TestCommandStatusIB (1884), TestInvokeResponseIBWithCommandDataIB (1908), ...WithCommandStatusIB (1932), TestInvokeResponseIBWithMalformData (1953) | ported | `TestCHIPInformationBlocks` |
| TestReadRequestMessage (2179), TestSubscribeRequestMessage (2414), TestSubscribeResponseMessage (2431), TestReportDataMessage (2162), TestWriteRequestMessage (2196), TestWriteResponseMessage (2397), TestInvokeInvokeRequestMessage (2019), TestInvokeInvokeResponseMessage (2080), TestTimedRequestMessage (2448), TestEmptyEventReports (1632), TestEmptyAttributeReportIBs (1699) | ported | |
| TestDataVersionFilterIBs (1350), TestEventFilters (1395), TestAttributePathList (1464), TestEventPaths (1513), TestEventReports (1611), TestAttributeReportIBs (1678), TestAttributeStatuses (1793), TestAttributeDataIBs (1839), TestInvokeRequests (1977), TestInvokeResponses (1998) | ported | as the arrays of the message tests; there is no list type of its own |
| TestInvokeRequestMessageRequestFlags (2271), TestWriteRequestMessageRequestFlags (2298) | partially ported | the decoding side: every encoding of the flags CHIP produces (false flags omitted or written) decodes to the flags. Our encoder always writes TimedRequest and (for Invoke) SuppressResponse, as revision 13 requires |
| TestInvokeRequestMessageEndOfMessageReservation (2036), ...EndOfRequestReservation (2055), TestInvokeResponseMessageEndOfMessageReservation (2097), ...ReservationForEndandMoreChunk (2115), ...EndOfResponseReservation (2138) | not applicable | CHIP's buffer reservation API; our report builder measures with `tlv.Writer.Len` |
| ...GroupcastRejectsTimedRequestFlag (2355, 2360), ...RequestFlagsPreserveBufferError (2387, 2392) | not applicable | CHIP builder options (peer revision, groupcast) and buffer errors |
| TestCheckPointRollback (2465) | not applicable | CHIP's writer checkpoint |

## TestStatusIB.cpp and TestStatusResponseMessage.cpp

`TestCHIPStatusIB`: TestStatusIBToFromChipError (60) through `StatusIB.Err` and `StatusOf`;
TestStatusIBEqualityOperator (134); ConversionsFromClusterStatusCodeWork (170). Partially:
TestStatusIBErrorToString (111) checks our own text. One difference: CHIP turns any status with a
cluster status into FAILURE plus that cluster status; here the pair round-trips as given.
`TestCHIPStatusResponseMessage`: Positive (91) and Negative (107).

## TestAttributePathExpandIterator.cpp and TestTimedHandler.cpp

`TestCHIPAttributePathExpand` runs all eight tests (TestAllWildcard :52, TestWildcardEndpoint :139,
TestWildcardCluster :171, TestWildcardClusterGlobalAttributeNotInMetadata :206, TestWildcardAttribute
:242, TestNoWildcard :282, TestFixedPathExpansion :315, TestMultipleClusInfo :378) over CHIP's
`DefaultMockNodeConfig` (attribute-storage.cpp:70-108). The expansion order is CHIP's: ClusterRevision,
FeatureMap, the cluster's attributes, GeneratedCommandList, AcceptedCommandList, AttributeList.

`TestCHIPTimedHandler`: TestInvokeFastEnough (:131), TestWriteFastEnough (:136), TestInvokeTooSlow
(:185), TestWriteTooSlow (:191) with the fake clock instead of sleeping, TestInvokeNeverComes (:196):
the server's exchange is closed by the response timeout and no timer is left.

## TestReadInteraction.cpp, TestCommandInteraction.cpp, TestWriteInteraction.cpp

Ported: TestReadHandlerMalformedReadRequest1 (:5628) and ...2 (:5672) (an unterminated and an
empty ReadRequest get INVALID_ACTION), TestCommandHandler_UnicastMissingSuppressResponseAndTimedRequestAreFalse
(:1883), TestCommandHandler_RejectMultipleIdenticalCommands (:2514),
TestCommandHandler_RejectMultipleCommandsWhenHandlerOnlySupportsOne (:2618).

Deferred commands (`defer_test.go`, CHIP's `CommandHandler::Handle` as `Context.Defer`):
TestCommandSenderCommandAsyncSuccessResponseFlow (:2369; also: the request acknowledged at once as
`CommandHandlerImpl::FlushAcksRightAwayOnSlowCommand` does, and never retransmitted),
CommandSenderDeletedWhenResponseIsPending (:2402), TestCommandHandler_ReleaseWithExchangeClosed
(:2815, the session closed while the handle is held). Not applicable: TestCommandHandler_GetExchangeContextWhenAsync
(:2838, a CHIP API).

Subscriptions (`subscribe_test.go`, a subscriber of raw messages over `internal/stacktest`):
TestSubscribeRoundtrip (:2723), TestSubscribeUrgentWildcardEvent (:3288),
TestSubscribeWildcardEndpointEvent (:3244), TestSubscribePartialOverlap (:3847),
TestSubscribeSetDirtyFullyOverlap (:3919), TestSubscribeInvalidInterval (:4148, server side: the
CHIP client refuses to send it), TestPostSubscribeRoundtripStatusReportTimeout (:4194),
TestSubscribeRoundtripStatusReportTimeout (:4313), TestReadHandlerMalformedSubscribeRequest (:5580),
TestReadHandlerInvalidSubscribeRequest (:5864), TestSubscribeSendUnknownMessage (:5715),
TestSubscribeSendInvalidStatusReport (:5791), TestSubscribeInvalidateFabric (:5908),
TestSubscriptionReportWithDefunctSession (:6022). Data version filters (`read_events_test.go`):
TestReadRoundtripWithDataVersionFilter (:1431), ...WithNoMatchPathDataVersionFilter (:1485),
...WithMultiSamePathDifferentDataVersionFilter (:1543), ...WithSameDifferentPathsDataVersionFilter (:1602).

Partially: TestProcessSubscribeRequest (:2296) and TestReadHandlerSetMaxReportingInterval (:886),
non-ICD branch: the max interval is the ceiling, within max(3600, ceiling); there is no
SetMaxReportingInterval, and the CHIP request's ListIndex 5 is left out (we refuse list indexes in
reads, CHIP later). TestSubscribeEarlyReport (:3081): the urgent report at the min interval, not the
scheduler's timestamps (`TestCHIPSubscribeUrgentEvents`).

Disagree, ported with the spec: TestSubscribeInvalidAttributePathRoundtrip (:4041). CHIP establishes
a subscription whose only path is invalid; 8.4.3.2 step 7.a answers INVALID_ACTION.

Not portable yet: the client side (ReadClient, CommandSender, WriteClient: we have no client yet),
ICD cases (TestICDProcessSubscribeRequest*: we are not an ICD), subscription resumption, and CHIP
engine internals (handler pools, buffer reservations, group commands). The server behaviours those
files exercise through a full CHIP stack (read chunking, invalid paths, write statuses, timed flags)
are covered by the spec tests below instead.

## TestEventLogging.cpp, TestEventLoggingNoUTCTime.cpp, TestEventPathParams.cpp

`TestCHIPEventLogging`: TestCheckLogEventWithEvictToNextBuffer (:179, NoUTCTime :213) and
TestCheckLogEventWithDiscardLowEvent (:255, NoUTCTime :296) with CHIP's buffer sizes (120 bytes with
UTC timestamps, 128 without). The UTC test's precondition (:139-147, three events fit and four do
not) holds for our 39-byte event; without UTC our event is 32 bytes, so four fit, which the NoUTCTime
test allows. `TestCHIPEventPathParams`: all eight cases (SamePath :42 to ConcreteEventPathDifferentEventId :122).

## TestReportingEngine.cpp, TestReportScheduler.cpp

`TestCHIPMergeOverlappedAttributePath` (:369) and `TestCHIPMergeAttributePathWhenDirtySetPoolExhausted`
(:424) on a subscription's dirty set (CHIP has one global set; the merge rules are the same, 8
paths). Not applicable: TestBuildAndSendSingleReportData (:186, engine internals; chunked reports are
`TestStackChunkedRead`), ...LargePayload (:263, TCP), TestShutdownForgetsScheduledRun (:502),
TestInitRequiresTheSameEventManagementUntilShutdown (:520), TestInitAgainLeavesReportsInFlight (:535).
TestReportScheduler: TestReportTiming (:330) partially, through reports (`TestCHIPReportTiming`;
CancelReport has no counterpart); the handler list, observer callbacks, synchronized scheduler and
report deferral (:266, :398, :473, :813, :866, :922) are scheduler internals we do not have.

## Specification rules

| Section | Test |
|---|---|
| 10.6.2.5 path examples, 10.6.4.5 append with ListIndex null | TestSpecAttributePathExamples |
| 10.6.1 tag order and 10.6/10.7 tag numbers byte for byte; 8.4.3.3 SuppressResponse in a Read report | TestSpecEncodings |
| 10.2.2 unknown context tags and other tag forms ignored; revision optional on receipt | TestSpecUnknownTagsIgnored |
| schemas: missing mandatory fields, widths, types, repeated tags, trailing data | TestSpecMalformed |
| 8.4.3.2 step 1.b concrete read paths: UNSUPPORTED_ACCESS before existence, then ENDPOINT, CLUSTER, ATTRIBUTE, READ, then the attribute's privilege | TestSpecReadConcreteStatuses |
| 8.4.3.2 step 1.c wildcard paths: unreadable and denied paths silently dropped | TestSpecReadWildcardDiscards |
| 8.9.2.6 Valid Read Attribute Paths, 8.9.3 Valid Event Paths: INVALID_ACTION | TestSpecReadInvalidPaths |
| 7.13 global attributes from the cluster description | TestSpecGlobalAttributes |
| 8.4.3.2 step 3.a DataVersionFilters | TestSpecDataVersionFilter |
| 10.2.3, 10.7.3, 10.6.4.3.1 chunks within MaxPayload, MoreChunked and SuppressResponse, a long list as empty list plus appends | TestSpecChunking, TestStackChunkedRead |
| 8.4.3.4 step 2.c a client's non-SUCCESS StatusResponse ends the read | TestStackReadAborted |
| 8.7.3.2 write statuses in order, NEEDS_TIMED_INTERACTION, UNSUPPORTED_ACCESS for a fabric-scoped list without a fabric, DATA_VERSION_MISMATCH, CONSTRAINT_ERROR, list append; Valid Write Attribute Paths; wildcard endpoint | TestSpecWriteStatuses |
| 8.8.2.3 invoke statuses, response command with CommandRef, SuppressResponse, MaxPathsPerInvoke, INVALID_COMMAND from field decoding | TestSpecInvokeStatuses |
| 8.7.2.3, 8.8.2.3 steps 1-3 timed invoke; TIMED_REQUEST_MISMATCH both ways | TestSpecTimedFlags |
| 8.2.5.3 unexpected or malformed actions: INVALID_ACTION; subscriptions refused with RESOURCE_EXHAUSTED | TestSpecUnexpectedActions |
| write and invoke over the network; Context.After runs after the response | TestStackWriteInvoke |
| 4.12.5.2.2 step 1.b an ack before MRP_STANDALONE_ACK_TIMEOUT (exchange `FlushAck`) | exchange TestSpecFlushAck |
| 8.8.2.3 step 2.d deferred commands: TIMEOUT (8.10.1) at the deadline | TestSpecInvokeDeadline |
| 8.8.2.3 step 1.b-c results of a deferred command: status, error, data, completed before returning, error return | TestSpecDeferredResults |
| Server.Invoke without an exchange answers at once | TestSpecInvokeWithoutExchange |
| 8.8.2 a timed invoke may wait; the timeout bounds the request only | TestSpecDeferredTimedInvoke |
| pending invokes: the node-wide cap (32) BUSY past it; a fabric holds at most an equal share (Config.Fabrics), so a second fabric gets a slot | TestSpecPendingInvokesGlobalCap, TestSpecPendingInvokesFabricShare |
| 8.9.4.2 a wildcard endpoint in a unicast Invoke (provisional) is INVALID_ACTION and runs nothing, as CHIP | TestSpecInvokeWildcardEndpointRefused |
| 8.8.3.2 SuppressResponse with a deferred command: nothing sent | TestSpecDeferredSuppressResponse |
| 8.2.5.3 step 4.c waiting invokes bounded: BUSY; a message on a waiting exchange: INVALID_ACTION | TestSpecPendingInvokesBounded |
| 8.2.5.3 step 4.a, 2.11.2.1 more than MaxReadPaths (32) attribute paths, event paths or filters: PATHS_EXHAUSTED | TestReadPathsExhausted |
| report chunks made one at a time: memory bounded by one message and one path's expansion | TestReadIsLazy |
| 7.14.1.1 event numbers grow across restarts (stored EventNumberEpoch ahead) | TestSpecEventNumberAcrossRestart |
| 7.14.1.2 timestamps: System Time without trusted UTC, POSIX ms with it; an event larger than a buffer is refused | TestSpecEventTimestamps |
| 8.4.3.2 steps 4-6 event reads: concrete path statuses in order, records in number order, EventFilter (another node's filter ignored), event privilege, 7.14.4 fabric-sensitive records (none without a fabric, none of a removed fabric) | TestSpecReadEvents |
| 8.4.3.2 steps 1, 4, 7.a, 7.b subscribe refusals; 8.2.5.3 PATHS_EXHAUSTED | TestSpecSubscribeRefused |
| 8.5.3.4 DataVersionFilters only prime; 7.10.3 a version change after a write is reported with the new version | TestSpecSubscribeDataVersionFilter |
| 2.11.2.2 table bound, 3 per fabric kept; 8.5.2.3 KeepSubscriptions false ends only the subscriber's own | TestSpecSubscriptionLimits |
| 8.5 an urgent event triggers a report only when the subscriber may read it (8.4.3.2 step 6.a) | TestSpecUrgentEventNeedsAccess |
| access revoked after Subscribe: a concrete path gets UNSUPPORTED_ACCESS, a wildcard is left out, no events (8.4.3.2 on each report) | TestSpecSubscribeAccessRevoked |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| InteractionModelRevision | spec 10.2.2.2: every message carries it; CHIP 14 (1.7) | we send 13 (spec 1.6.1, 8.1.1); a missing one is accepted | CHIP does not require it either |
| SuppressResponse, TimedRequest absent | spec 10.7.6, 10.7.9: TimedRequest has no "omit" note; CHIP omits false flags from revision 14 | absent is false | interop with CHIP 1.7 peers |
| FabricFiltered absent in ReadRequest | mandatory (10.7.2) | refused | spec; chip-tool always sends it |
| Repeated context tag in a path list | TLV lists allow repeats | refused | a path with two endpoints has no meaning |
| CommandFields not a structure | 10.6.12.1: a structure | refused | |
| MaxPayload | spec 4.4.4: 1280 bytes for IP + UDP + message | 1198 bytes of IM payload: 1232 less the 8-byte secure unicast header, 10-byte protocol header with ack and 16-byte MIC | |
| Long lists in a report | 10.6.4.3.1 offers three patterns; CHIP packs as many items as fit into the first IB | an empty list, then one append per item, only when the whole list does not fit in one message | simplest compliant pattern |
| Wildcard expansion order | spec: none | CHIP's (see above) | the official test expects it |
| Read with ListIndex | 8.9.2.1 allows nested paths; CHIP refuses them | INVALID_ACTION | as CHIP |
| Invoke paths | 11.1.5.23 MaxPathsPerInvoke at least 1 | 1 | no batching needed yet |
| Event buffers | 7.14.2: by priority, newer overwrite older | CHIP's chain: every record enters the DEBUG buffer (512 B), an evicted one moves to INFO (512 B) and CRITICAL (1024 B) while its priority is higher, else it is dropped; numbers stored 0x10000 ahead (CHIP's epoch) | CHIP's tests depend on this layout |
| Event timestamps | 7.14.1.2: System or POSIX time | System Time (ms since the store started) unless `EventStoreConfig.UTC` gives trusted time; no delta timestamps | the node has no trusted time (3.5.6) |
| Change detection | CHIP: `MatterReportingAttributeChangeCallback` per attribute | `Server.MarkDirty(path)` per path, and `CheckVersions` (after every request, before every report) marks a cluster whose DataVersion moved, unless it implements `DirtyReporter` | cluster servers already bump DataVersion (7.10.3); changes made outside a request call `CheckVersions` or `MarkDirty` |
| Dirty set | CHIP: one global set of 8 with generations | one set of 8 per subscription, CHIP's merge rules | no generations needed |
| Subscribe with no error-free path | 8.4.3.2 step 7.a: INVALID_ACTION; CHIP establishes it | INVALID_ACTION | spec |
| Max interval | 8.5.3.2: MinIntervalFloor ≤ MaxInterval ≤ max(3600, ceiling); CHIP non-ICD answers the ceiling, ICD its idle duration | the ceiling, and 1 s for a ceiling of 0 | not an ICD; a 0 s max would report back to back |
| Empty reports | 8.6.2 MAY set SuppressResponse; CHIP never does in a subscription | never set: every report gets a StatusResponse | as CHIP; a silent subscriber ends the subscription |
| Missing StatusResponse | 8.5: MAY terminate or re-synchronise | terminate after ResponseTimeout (30 s) or an MRP failure | as CHIP |
| Subscription limits | 2.11.2.2: ≥3 per fabric, ≥3 paths each | up to 32 attribute paths, 32 event paths, 32 filters each (PATHS_EXHAUSTED past it); `MaxSubscriptions` 48 in all; a full table ends the oldest subscription of the fabric holding the most when it holds more than 3 (or is the requester with 3), else RESOURCE_EXHAUSTED | CHIP's fabric-fair eviction |
| Report exchanges | spec silent; CHIP limits reports in flight | reports due (min interval passed) start at the end of the request that made them due, before the peer's next request is handled; CHIP schedules its engine for the next turn of its event loop (ScheduleRun through ScheduleWork), so the order there depends on the loop (TC_FAN_3_1 counts reports right after a read; node TestFanReportsBeforeNextAnswer, TestReportDue*); a session always gets `SharedReportsPerSession` (2) Report transactions in flight and up to `MaxReportsPerSession` (8, room for a controller's separate subscriptions per attribute) while fewer than half of `MaxReportsInFlight` (16) are taken, the rest wait for a slot (TestReportSlotsShared: two silent sessions leave room for a third); a full exchange pool delays a report by 1 s instead of ending the subscription (TestSpecReportsInFlightBounded, TestSpecReportWaitsForExchange) | a subscriber that never answers could otherwise hold the exchange pool for 30 s per report and starve other fabrics |
| KeepSubscriptions false | 8.5.2.3: the subscriber's existing subscriptions end | same fabric and peer node ID (CHIP `IsFromSubscriber`); over PASE the same session; done before the request is validated, as CHIP | |
| Subscriptions and sessions | spec silent | a subscription ends with its session (`SessionClosed`) or its fabric (`FabricRemoved`); not persisted, no resumption after a restart | CHIP's ReadHandler releases with its session; CHIP's subscription resumption is not in the spec, the subscriber resubscribes after its liveness timeout |
| Fabric-sensitive events | 7.14.4 | a record of a removed fabric is dropped (`EventStore.FabricRemoved`, as CHIP's EventManagement::FabricRemoved; the node calls it from the fabric table's OnRemove), and a fabric-sensitive record without a fabric is shown to nobody | a fabric index is reused (Revert leaves it free), so the next commissioner would read the previous one's ACL events |
| Changes Omitted (C) | 7.7.1 | `AttributeInfo.ChangesOmitted` left out of change reports, reported when primed | |
| Paths per Read | 2.11.2.1: at least 9 (CHIP kMinSupportedPathsPerReadRequest); CHIP serves more from a shared pool and answers PATHS_EXHAUSTED past it | at most 32 of each kind per Read, PATHS_EXHAUSTED past it; the report is produced lazily | a 1198-byte request of 594 wildcards built 1.6 MB of chunks up front |
| Access in a chunked Write | 8.7.3.2 checks each path | decisions cached per path and privilege for the whole transaction, as CHIP WriteHandler mACLCheckCache (TestStackChunkedWriteKeepsAccess) | an ACL replace in the first chunk would otherwise refuse the writer's own later chunks and leave the fabric without an ACL |
| After-actions | | `Context.After` runs when the response was handed to the exchange, and also when it could not be encoded, was too large or failed to send (TestStackAfterRunsWithoutResponse); no after-action of ours depends on delivery | the command already ran: RemoveFabric of the requester's fabric, a fail-safe expiry or closing PASE must not be skipped |
| Deferred commands | 8.8.2.3 step 2.d allows asynchronous completion; CHIP holds a `CommandHandler::Handle` with no server deadline (the client's response timeout ends it) | `Context.Defer` returns a `Deferred`; the request is acked at once; at `InvokeTimeout` (5 s) the waiting commands are answered TIMEOUT | a CHIP client waits round trip + `kExpectedIMProcessingTime` (2 s): `CommandSender.cpp:150`, `Session::ComputeRoundTripTimeout`; with the default MRP intervals about 10.5 s, so a 5 s answer arrives with room for retransmissions |
| Waiting invokes | spec silent; CHIP bounded by its handler pool | `MaxPendingInvokesPerSession` (8), `MaxPendingInvokes` (32), both in `Config`; past them BUSY before the commands run (8.2.5.3 step 4.c); a waiting invoke ends with its session, an unexpected message on its exchange or `CancelInvokes`, after-actions still run | a client cannot hold the exchange pool |
| Response timeout | spec: none; CHIP: the exchange's response timeout | 30 s waiting for a chunk's StatusResponse or for the action after a Timed Request, then the exchange closes | no exchange left open by a silent client |
| Access Control | 6.6.6.2 | `Config.Access`; the node passes its `access.Table`. The ISD of 6.6.6.3 comes from the session (`Server.Subject`): PASE is a commissioning subject with its session's fabric (0 until AddNOC), CASE is commissioning when its fabric is the pending one | |

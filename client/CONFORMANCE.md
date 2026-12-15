# client conformance against the connectedhomeip tests and the specification

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0` (cited by
line, not vendored):

- `src/app/tests/TestReadInteraction.cpp` (137 tests): the ReadClient cases
- `src/app/tests/TestBufferedReadCallback.cpp` (3 tests)
- `src/app/tests/TestCommandInteraction.cpp` (71 tests): the CommandSender cases
- `src/app/tests/TestWriteInteraction.cpp` (37 tests): the WriteClient cases
- `src/controller/tests/TestWriteChunking.cpp` (10 tests), `TestReadChunking.cpp` (5 tests)
- for behaviour without a test: `src/app/ReadClient.cpp` (resubscription backoff :145, liveness
  :1048, unsolicited reports :674), `WriteClient.cpp` (no chunked timed write :181),
  `src/messaging/ExchangeContext.cpp` (defunct sessions :485), `src/lib/core/CHIPConfig.h`
  (`CHIP_RESUBSCRIBE_*`)

and Matter Core Specification 1.6.1: 8.4-8.8, 10.6, 10.7 (numbers and rules cited, no text).

Run them with `go test ./client -v`. The device is a real `im.Server` with a test cluster (like
CHIP's UnitTesting cluster: integers, two writable lists, a timed attribute, echo, failing and
timed commands, an event) over a PASE session on `internal/stacktest`; crafted answers come from
a scripted device that replaces the server's protocol handler. Fake clock, nothing sleeps.
Fuzz targets: `FuzzAssembler` (arbitrary report chunks: no panic, every value one element),
`FuzzResponses` (a device answering read, invoke, write and subscribe with arbitrary messages: no
panic, every operation ends, no exchange left).

## Counts

| Source | Tests | Ported | Partially ported | Not portable yet / not applicable |
|---|---|---|---|---|
| TestBufferedReadCallback.cpp | 3 | 2 | 1 | 0 |
| TestReadInteraction.cpp (client cases) | 18 | 13 | 2 | 3 |
| TestCommandInteraction.cpp (CommandSender) | 30 | 5 | 0 | 25 |
| TestWriteInteraction.cpp (WriteClient) | 18 | 4 | 0 | 14 |
| TestWriteChunking.cpp | 10 | 2 | 0 | 8 |
| TestReadChunking.cpp | 5 | 1 | 1 | 3 |

## TestBufferedReadCallback.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestBufferedSequences (:564) | ported | `TestCHIPBufferedSequences`: all 13 sequences, IBs spread over chunks of 7 |
| TestBufferedChunkedSequences (:621) | ported | `TestCHIPBufferedChunkedSequences`: 512-entry lists as ReplaceAll + AppendItems |
| TestInvalidInput (:546) | partially ported | our IBs always carry data; the equivalents are an append with a list index and data that is not TLV (both ErrMalformed), and an append without a replace (delivered, flagged `Appended`) |

## TestReadInteraction.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestReadClient (:790) | ported | `TestCHIPReadClient` |
| TestReadUnexpectedSubscriptionId (:813) | ported | |
| TestReadClientInvalidReport (:1062), TestReadClientSuppressResponseFlowWithInvalidReport (:1088) | ported | `TestCHIPReadClientInvalidReport`: INVALID_ACTION back unless SuppressResponse |
| TestReadClientInvalidAttributeId (:1143) | ported | 0xFFF18000 skipped |
| TestReadClientAttributeStatusIBWithSuccess (:1175) | ported | |
| TestReadClientReceiveInvalidMessage (:4874) | ported | BUSY ends the read, INVALID_ACTION back (CheckForInvalidAction) |
| TestReadRoundtrip (:1352), TestReadWildcard (:1988) | partially ported | `TestCHIPReadRoundtrip` against our server and test cluster, not CHIP's mock attributes |
| TestReadChunking (:2045) | ported | `TestCHIPReadChunking` |
| TestSubscribeRoundtrip (:2723), TestShutdownSubscription (:5967) | ported | `TestCHIPSubscribeRoundtrip`: priming, change, an hour of keep-alives, Close, INVALID_SUBSCRIPTION ends it on the server |
| TestSubscribeClientReceiveInvalidStatusResponse (:4962), WellFormedStatusResponse (:5056) | ported | |
| TestSubscribeClientReceiveInvalidReportMessage (:5149) | ported | |
| TestSubscribeClientReceiveUnsolicitedInvalidReportMessage (:5242), ...WithInvalidSubscriptionId (:5409) | ported | `TestCHIPUnsolicitedReports` |
| TestSubscribeClientReceiveInvalidSubscribeResponseMessage (:5315) | ported | |
| TestReadChunkingInvalidSubscriptionId (:5487) | ported | |
| TestReadClientGetMinEventNumber (:1846) | partially ported | `TestCHIPResubscribeEventMin`: a resubscription gets only newer events |
| TestReadClientGenerateAttributePathList (:1005), ...InvalidAttributePathList (:1032), ...OneEventPaths (:1262), ...TwoEventPaths (:1305) | not applicable | request building is `im`'s codec, tested there |
| DataVersionFilter cases (:1431-1988) | not portable yet | no cluster state cache keeping versions |

Our own: `TestSubscribeLivenessAndResubscribe` (liveness lapse, defunct session, immediate first
retry, backoff, reset after success), `TestCHIPResubscribeDelay` (the formula of
ComputeTimeTillNextSubscription with the CHIPConfig.h defaults).

## TestCommandInteraction.cpp (CommandSender)

| Test (line) | Status | Notes |
|---|---|---|
| TestCommandSenderCommandSuccessResponseFlow (:1761) | ported | every case also checks no exchange is left |
| TestCommandSenderCommandSpecificResponseFlow (:2439) | ported | |
| TestCommandSenderCommandFailureResponseFlow (:2457), LegacyCallbackUnsupportedCommand (:1631) | ported | plus a cluster-specific status kept whole |
| TestCommandSenderAbruptDestruction (:2476) | ported | cancel: no callback, exchange gone |
| the rest | not applicable | batch commands, groupcast, extendable callbacks and buffer reservation: one command per invoke here |

Our own: `TestTimedInvoke` (NEEDS_TIMED_INTERACTION, a Timed Request first, a refused one),
`TestInvokeBadResponses`, `TestInvokeUnacknowledged` (no ack: `Defunct`).

## TestWriteInteraction.cpp, TestWriteChunking.cpp

| Test (line) | Status | Notes |
|---|---|---|
| TestWriteRoundtrip (:1727), ...VersionMatch (:1633), ...VersionMismatch (:1678) | ported | `TestCHIPWriteRoundtrip`, plus a timed attribute |
| ListWriteFailureAfterUnexpectedStatusResponse (:1445) | ported | `TestWriteStatusResponse` |
| TestWriteChunking TestListChunking (:354) | ported | 100 message limits; each chunked write gives entries + 1 statuses |
| TestWriteChunking TestBadChunking (:542) | ported | entries from 850 bytes: refused before sending or written whole |
| WriteClient refuses a chunked timed write (WriteClient.cpp:181) | ported | `TestTimedChunkedWrite` (10.7.6.2) |
| the rest | not applicable | handler-side cases, groupcast, conflicting writers |

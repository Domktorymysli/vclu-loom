# mdns conformance

Sources, pinned at connectedhomeip commit `3e201930b3019c69194a6cc46f3505584dffdde0`, vendored
unchanged in `third_party/connectedhomeip/dnssd-tests/` (vectors transcribed into the Go tests,
each test names its file and line); RFC 1035, RFC 4034, RFC 6762, RFC 6763; Matter Core
Specification 1.6.1, section 4.3 (rules and examples used as vectors, no text copied).

Run with `go test ./mdns -v`: CHIP ports are `TestCHIP*`, RFC checks `TestRFC*`, spec checks
`TestSpec*`. Fuzz target: `FuzzParse` (any input parses or fails without panicking; a parsed
message packs and parses back to the same message).

## Codec (wire/tests, wire/records/tests)

| Test (line) | Status | Notes |
|---|---|---|
| TestQName.cpp IteratorTest (43), ErrorTest (95), InvalidReferencing (125) | ported | `readName`. A name is read whole, so CHIP's "first label then fail" cases are a failed read. Rule: every pointer points before the start of the run of labels it ends, which rejects loops and forward pointers |
| TestQName.cpp Comparison (177), CaseInsensitive* (212, 235), SerializedCompare (274) | ported | `Name.Equal` (ASCII case-insensitive, RFC 6762 16) |
| TestParser.cpp ParsesQuestion (85), QuestionUnicastFlagIsSplitFromClass (116), ResolvesCompressedRecordName (199), UnknownRecordTypeKeepsDataOpaque (259), AcceptsHeaderOnlyPacket (294), RejectsNonZeroOpcode (312), RejectsTruncatedHeader (347), RejectsRecordDataPastEndOfPacket (355) | ported | |
| TestParser.cpp ReportsEachSectionSeparately (141) | ported with a difference | CHIP keeps record data opaque; `Parse` decodes PTR, SRV, TXT, A, AAAA and NSEC and refuses the packet when that data is malformed (the test's one-byte TXT and A). The sections are checked with those two types changed to an opaque one |
| TestParser.cpp ParseDnsPacketAcceptsUpdateOpcode (329) | not applicable | unicast DNS UPDATE (SRP) parsing; mDNS only here |
| TestRecordData.cpp (32, 69, 109, 131, 148, 172, 226, 245, 263, 281) | ported | all ten: SRV, PTR with pointers, A, AAAA, TXT pairs (`TXTPairs`), zero-length TXT strings, trailing bytes after the SRV target, truncated PTR name |
| TestResourceRecord.cpp CanWriteSimpleRecord (44), CanWriteMultipleRecords (79), RecordCount (210), CacheFlushBit (254), SetClass (272), DeleteFormWritesEmptyRecordData (296) | ported | section counts checked through `Message.Pack` |
| TestResourceRecord.cpp ErrorsOutOnSmallBuffers (162) | ported | every size limit below the record fails, the exact size fits; an additional record over the limit is dropped and not counted |
| TestResourceRecord.cpp RecordOrderIsEnforced (140) | not applicable | sections are separate slices of `Message`, so records cannot be written out of order |
| TestResourceRecordIP.cpp (34, 137), TestResourceRecordPtr.cpp (29), TestResourceRecordSrv.cpp (29), TestResourceRecordTxt.cpp (29) | ported | byte for byte |
| TestRecordWriter.cpp BasicWriteTest (29), SimpleDedup (59), ComplexDedup (87), TonsOfReferences (132) | ported | byte for byte, same pointer targets |
| TestRecordWriter.cpp UncompressedAvoidsPointers (166) | not applicable | CHIP's uncompressed write serves SRP updates |

RFC checks: RFC 1035 4.1.4 compression example (read and write, same layout), RFC 4034 4.3 NSEC
example (read and write), RFC 6763 6.1 empty TXT is one zero byte, RFC 6762 18.14 SRV target
compressed. Messages with a non-zero opcode or rcode are refused (RFC 6762 18.3, 18.11).
NSEC windows must be in increasing order, once each (RFC 4034 4.1.2; found by the fuzzer).

## Matter names and TXT keys (dnssd/tests)

| Test (line) | Status | Notes |
|---|---|---|
| TestServiceNaming.cpp TestMakeInstanceName (34) | ported | the buffer-size loop does not apply to Go strings |
| TestServiceNaming.cpp TestExtractIdFromInstanceName (56) | ported | all valid and invalid names; the null-pointer cases do not apply |
| TestServiceNaming.cpp TestMakeServiceNameSubtype (98), TestMakeServiceTypeName (173), TestMakeServiceTypeNameRejectsInstanceName (287), TestUnknownFilterTypeIsRejected (360) | ported | `ServiceName` returns the full name; the test compares it without protocol and domain to CHIP's string. Device type codes over 32 bits are refused (CHIP truncates them) |
| TestServiceNaming.cpp TestIsValidCommissionInstanceName (260), TestMakeHostNameEmptyInput (272), TestSkipServiceSubtypeLabels (331) | ported | |
| TestServiceNaming.cpp TestMakeServiceTypeNameSubtypeCapacity (295), TestZeroLengthDestination (309) | not applicable | caller-provided C buffers |
| TestTxtFields.cpp TestGetTxtFieldKey (44), CaseInsensitive (98), TestGetProduct (124), TestGetVendor (148), TestGetLongDiscriminator (169), TestGetCommissioningMode (181), TestGetDeviceType (221), TestNumericDecimalStrictness (235), TestGetDeviceName (259), TestGetRotatingDeviceId (278), TestGetPairingHint (318), TestGetPairingInstruction (332), TestGetCommissionerPasscode (358), TestFillDiscoveredNodeDataFromTxt (398) | ported | CHIP returns 0 for an absent or invalid number; here optional keys are `dm.Optional` and the test reads `Or(0)` |
| TestTxtFields.cpp SII, SAI, SAT, T, ICD for discovered (966-1252) and resolved nodes | ported | one parser serves both kinds; each case runs on an operational and a commissionable record |
| TestTxtFields.cpp TestGetJointFabricMode (199) | not ported | JF is behind CHIP's joint fabric build flag; key not implemented |
| TestTxtFields.cpp IsDeviceSessionIdle/Active (1283-1324) | not applicable | `IsDeviceTreatedAsSleepy` compares with the local MRP defaults: an MRP decision for the controller, not a TXT rule |

Spec checks (`naming_spec_test.go`): 4.3.2.1 instance name example, 4.3.2.3 `_I` subtype example,
4.3.1.1 host name from 48- and 64-bit MAC (upper hex) and random 12/16-digit names, 4.3.1.3
and 4.3.1.14 subtype browse names, 4.3.1.14 TXT examples (order and parse back), 4.3.1.6 VP
without product, 4.3.1.10 RI upper hex and at most 50 bytes, 4.3.4 examples (SII=5300, SAI=1250,
SAT=1250, T=6), clamping SII and SAI to one hour and SAT to 65535 ms (CHIP's advertiser clamps
the same way), T only in operational records. `FuzzTXT` parses arbitrary TXT data.

Spec rules beyond CHIP: `D` with more than four digits or over 4095 is ignored (4.3.1.5;
CHIP keeps it, so the TestIncrementalResolve port expects 0 for `D=22345`); DN and PI are cut
on a UTF-8 boundary (4.3.1.9, 4.3.1.12); `IC` (4.3.2.7) is read and written for operational
records only, and `IC=1` adds the `_IC` subtype (4.3.2.5) (`TestSpecIncompleteCommissioning`).
`JF` (4.3.1.13) is not implemented.

Writing differences from CHIP: with ICD=1 the SII key is left out, as CHIP does (the spec does
not say so); an empty TXT record is one empty string (RFC 6763 6.1) where CHIP writes `=`,
which its own parser reads as the same empty entry.

## Responder (minimal_mdns/tests, responders/tests, RFC 6762)

Tests run a `Responder` on a `MemNetwork` with a fake clock and a querier host on the same
link. CHIP's `CheckOnlyServer.h` counts answers and additionals together, wants every expected
record once and compares TXT entries as a set; `checkExactly` does the same, with NSEC records
left out (we send them, RFC 6762 6.1; CHIP does not).

| Test (line) | Status | Notes |
|---|---|---|
| TestQueryReplyFilter.cpp (40, 76) | ported | `matches` |
| TestResponseSender.cpp SrvAnyResponseToInstance (97), SrvTxtAnyResponseToInstance (116), PtrSrvTxtAnyResponseToServiceName (138), PtrSrvTxtAnyResponseToInstance (163), PtrSrvTxtSrvResponseToInstance (187), PtrSrvTxtAnyResponseToServiceListing (210), NoQueryResponder (234), PtrSrvTxtMultipleRespondersToInstance (290), PtrSrvTxtMultipleRespondersToServiceListing (322) | ported with adapted names | CHIP's free names `<tag>.service`/`<tag>.instance` are DNS-SD names here (`_<tag>._udp.local`, `inst._<tag>._udp.local`), since a `Service` is always type plus instance |
| TestResponseSender.cpp AddManyQueryResponders (254) | partially ported | seven services answer (CHIP's minimum); re-adding one object is CHIP's API |
| TestAdvertiser.cpp OperationalAdverts (272), CommissionableAdverts (415), CommissionableAndOperationalAdverts (549) | ported with two differences | (1) with two fabrics CHIP lists `_matter._tcp` twice in the enumeration and marks it as possibly wrong; we list it once. (2) CHIP passes the rotating ID as text (`id_that_spins`); we take octets and write upper hex (spec 4.3.1.10). The ICD LIT case (CHIP behind `CHIP_CONFIG_ENABLE_ICD_SERVER`) runs too. Re-advertising is `Registration.Update` |
| TestAdvertiser.cpp AnnouncesOnAnEndpointAddedLater (395) | ported | `InterfacesChanged` announces on the new interface (MemNetwork); on `UDPNetwork` it also opens sockets on new interfaces and closes those of vanished ones (`TestUDPRefreshJoinsAndLeaves`, loopback, skipped where loopback cannot join the group). `WatchInterfaces` polls and calls it on a change (`TestWatchInterfaces`) |
| responders/tests TestQueryResponder.cpp, TestPtrResponder.cpp, TestIPResponder.cpp | not applicable | CHIP's responder object model (iteration order, fixed storage, per-responder TTL override). What they check that applies: PTR is shared and A/AAAA carry cache-flush (`TestSpecCommissionableRecords`), PTR TTL default (here 4500 s, RFC 6762 10; CHIP uses 120 s for all) |
| TestMinimalMdnsServer.cpp, TestMinimalMdnsAllocator.cpp, TestPacketSourceFilter.cpp, TestResolverQueryNames.cpp | not fetched | CHIP server plumbing and allocator; the source filter (drop own packets) is replaced by comparing records with ours |

RFC 6762 behaviour (`responder_rfc_test.go`), each with a test:

- 8.1 probing: three QU probes of type ANY 250 ms apart, the first within 250 ms, proposed
  SRV/TXT/addresses in the authority section without cache-flush; nothing answered while probing.
- 8.2 simultaneous probe tie-break per interface: the loser waits 1 s and probes again; our own
  probe heard back is equal and ignored.
- 8.1 rate limit: after 15 conflicts in 10 s probing pauses 5 s.
- 8.3 announcing: all records, unique ones with cache-flush, twice, one second apart.
- 8.4 update: a TXT change is announced again; dropped subtype PTRs get a goodbye.
- 9 conflicts: during probing any foreign record at a probed name, afterwards a different
  SRV/TXT (instance) or address (host). Commissionable instances get a new random name (spec
  4.3.1), the host gets a new random name and everything is probed again. Operational names
  are kept and reported through `OnConflict` (spec 4.3.2.1 makes them unique; RFC 6762 would
  rename) — a deliberate difference. Our own records heard back are no conflict. A conflict
  rename survives `Update` with the name first given (`TestUpdateKeepsConflictName`).
  mDNS has no authentication, so any host on the link can claim our names (spoofed SRV, TXT
  or address records) and force renames without end; the only brake is the RFC 8.1 pause
  (5 s after 15 conflicts in 10 s). Spec 4.3.1.15 accepts this as a local denial of service.
- 5.4 QU questions answered by unicast; 6.7 legacy unicast (source port not 5353): ID and
  question echoed, TTL at most 10 s, no cache-flush.
- 6 per-record multicast rate limit per interface: once a second, every 250 ms when the
  query is a probe (announcements and goodbyes are not limited, but count);
- 6 shared answers delayed 20-120 ms, unique answers at once; 7.1 known-answer suppression
  (TTL at least half ours); 7.2 truncated queries wait 400-500 ms for more known answers.
- 6.1 NSEC negative answers; 6.2 only the receiving interface's addresses; 10.1 goodbye with
  TTL 0 on removal and, with the host records, on Close; 10 TTLs 120 s (SRV, addresses, NSEC)
  and 4500 s (PTR, TXT).
- RFC 6763 12 additional records: PTR brings SRV, TXT and addresses, SRV brings addresses.
  The enumeration (RFC 6763 9) also lists subtype names, as CHIP does.

Not implemented: duplicate question and answer suppression (RFC 6762 7.3, 7.4), the
quarter-TTL multicast exception for QU questions (5.4), reannouncing after link changes beyond `InterfacesChanged`, sleep proxy, and
commissioner discovery (`_matterd._udp`, spec 4.3.3) beyond its names.

Spec checks: 4.3.1.14 (first example) record set announced, plus the enumeration PTRs;
4.3.1.3 subtypes (`_CM` only with CM other than 0, `_V`/`_T` only when set, `_S` is the upper
four bits of `D`); 4.3.2.9 SRV query gives host, port and AAAA. `FuzzResponder` feeds any
packet to an announced responder, multicast or legacy, which must keep answering.

## Browser (dnssd/tests)

| Test (line) | Status | Notes |
|---|---|---|
| TestIncrementalResolve.cpp TestParseOperational (270), TestParseCommissionable (349) | ported | records fed to `Browser`; addresses of other hosts and TXT records at the host name are ignored; link-local addresses carry the interface as zone |
| TestIncrementalResolve.cpp TestStoredServerName (110), TestCreation (165), TestInactiveResetOnInitError (176), TestLongNonMatterNameReturnsUnsupportedServiceName (193), TestStart* (216, 234, 252) | not applicable | state of CHIP's fixed-storage IncrementalResolver; the browser caches any name |
| TestActiveResolveAttempts.cpp TestSinglePeerAddRemove (50), TestSingleBrowseAddRemove (93) | partially ported | timing only: next query after 1 s, then 2 s; stop ends queries. CHIP sends the first query at once; we wait 20-120 ms (RFC 6762 5.2). The first query asks for a unicast reply in both |
| TestActiveResolveAttempts.cpp TestRescheduleSamePeerId (137), TestRescheduleSameFilter (169), TestLRU (203), TestNextPeerOrdering (278), TestCombination (333) | not applicable | CHIP's fixed-size attempt table and its ordering |

RFC 6762 behaviour with tests: continuous querying 1 s, 2 s, 4 s ... capped at an hour (5.2);
known answers with more than half their TTL in each query (7.1, checked against our
responder staying silent); TTL expiry, goodbye removal after 1 s (10.1), cache-flush
replacing the set received over a second before (10.2); responses from ports other than
5353 ignored (6). The cache holds only names of active browses and lookups, their
instances and those instances' hosts (and names already cached, so goodbyes arrive), at most
256 records per name and 2048 in all; when full it refuses new records rather than evict
live ones, so a flood cannot push real instances out (it can still fill a browsed name
first: mDNS has no authentication, spec 4.3.1.15). Queries carry at most 32 questions and
fit one packet. After a PTR the browser asks for SRV and TXT, after an SRV for addresses.
`TestBrowseOwnResponder` browses our responder by subtype and looks up an operational
instance by SRV (spec 4.3.2.8, recommendation 3). `FuzzBrowser` feeds any packet.

Not implemented: duplicate question suppression (7.3), passive observation of failures (10.5),
cache maintenance queries at 80-95 % of TTL (5.2), and the controller's choice among several
addresses (CHIP's TestIPAddressSorter, TestRFC6724IPAddressScorer, not fetched).

## Real network

`UDPNetwork`: one socket per interface and family from `net.ListenMulticastUDP` (stdlib;
SO_REUSEADDR, plus SO_REUSEPORT on BSD and macOS, so the port is shared with the host's
responder). Go turns multicast loopback off there; we turn it back on through `syscall`
(Linux, macOS, BSD), otherwise mDNSResponder or avahi on the same host never hears us. On
Linux IP_MULTICAST_ALL and IPV6_MULTICAST_ALL are switched off so each socket gets only its
interface's packets; copies with a link-local source from another interface are dropped.
IPv6 only by default (spec 4.3 SHOULD); `UDPConfig.IPv4` adds 224.0.0.251 and A records.
No golang.org/x dependency. Sockets follow the interfaces: `InterfacesChanged` (or
`WatchInterfaces`, which polls) joins new interfaces and closes vanished ones. By default
every up, multicast, non-loopback, non-point-to-point interface with an address is used,
container links included (docker0, veth*, br-*): set `UDPConfig.Skip` (name prefixes) or
`UDPConfig.Interfaces` to leave them out. `Close` does not wait for the reader goroutines,
so a handler (OnChange, OnConflict) may call `Close` (`TestUDPCloseFromHandler`). On Windows loopback stays off (other responders on the same
host do not hear us). Not covered by `go test` (no real multicast in tests); checked by hand
with macOS `dns-sd`, avahi, `chip-tool discover` and `chip-all-clusters-app`, see
`contract/mdns/README.md`.

Source address check (RFC 6762 11): responder and browser drop packets whose source is
neither link-local nor inside a prefix of the receiving interface (`Interface.Prefixes`,
filled by `UDPNetwork` from the interface's subnets), so an off-link host cannot use us as a
reflector. The IP TTL 255 check is not possible with the standard library.

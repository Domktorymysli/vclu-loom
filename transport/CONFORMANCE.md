# transport conformance

Sources: connectedhomeip `src/transport/raw/tests/TestUDP.cpp` at commit
`3e201930b3019c69194a6cc46f3505584dffdde0`; Matter Core Specification 1.6.1, section 4.4.4.
Run with `go test ./transport -v`. The ported tests run against both `UDPConn` (loopback sockets)
and the in-memory `Network`; the IPv6 cases skip where the host has no `::1`.

| Test (line) | Status | Notes |
|---|---|---|
| CheckSimpleInitTest4 (226), CheckSimpleInitTest6 (239) | ported | the `Listen` step of TestCHIPCheckMessage |
| CheckMessageTest4 (231), CheckMessageTest6 (244) | ported | TestCHIPCheckMessage: header with source, destination and counter sent to itself. On a host without `::1` (some containers) the real-UDP IPv6 case and TestUDPDualStack skip; the in-memory IPv6 case always runs |
| UninitializedTransportSafety (251) | partially ported | there is no unbound UDP object in Go; send after `Close` fails (TestCHIPSendAfterClose) |
| StrictInitFailsOnIPv4BindError (282), TupleOptionalIPv4SkipsBindFailure (297), TupleRequiredTransportFailureAndRetry (335), TupleContinuesAfterMidTupleOptionalFailure (385) | not applicable | CHIP binds IPv6 and IPv4 as two transports in a tuple with a fake endpoint manager; here one socket bound to `[::]` is dual stack (TestUDPDualStack) |

Spec 4.4.4 (TestSpecMessageSizeLimit): a message over UDP, IP and UDP headers included, fits in
1280 bytes, i.e. 1232 bytes of payload over IPv6 and 1252 over IPv4. `Send` refuses larger
messages; `UDPConn` drops larger received datagrams before the handler.

Not covered yet: TCP (4.5, 4.15), BTP (4.19), multicast group membership for group messages (4.16).

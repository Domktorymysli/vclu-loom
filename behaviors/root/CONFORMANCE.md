# behaviors/root conformance

connectedhomeip has unit tests for two of these clusters at commit
`3e201930b3019c69194a6cc46f3505584dffdde0`, **not ported yet**:
`src/app/clusters/operational-credentials-server/tests/TestOperationalCredentials.cpp` and
`src/app/clusters/general-commissioning-server/tests/TestGeneralCommissioningCluster.cpp` (they
drive CHIP's cluster classes directly; porting means a harness for their mocks). Until then the
clusters are tested through the node, over a real PASE and CASE stack in memory
(`node/commission_test.go`, `node/spec_test.go`), against the rules of Matter Core Specification
1.6.1 chapter 11 cited in each test; the certification tests (`contract/cert/m1.txt`) are the
contract. Attribute and command access (privileges, timed, fabric-scoped) is read from the
generated data model metadata (connectedhomeip `data_model/1.4.2`), not restated by hand.

| Cluster | Implemented | Not implemented |
|---|---|---|
| Descriptor (9.5) | DeviceTypeList (Root Node 0x0016 rev 3), ServerList, ClientList, PartsList | TagList, EndpointUniqueID |
| Basic Information (11.1) | the mandatory attributes; NodeLabel and Location writable and persisted; SerialNumber when configured; events StartUp at boot, ShutDown at `Node.Close`, Leave before RemoveFabric (`node/events_test.go`) | ReachableChanged, optional attributes |
| General Commissioning (11.10) | ArmFailSafe with every branch of 11.10.7.2, SetRegulatoryConfig (LocationCapability IndoorOutdoor), CommissioningComplete with NoFailSafe / InvalidAuthentication and steps 1-5 | Terms and Conditions feature, network recovery |
| Operational Credentials (11.18) | AttestationRequest, CertificateChainRequest, CSRRequest, AddTrustedRootCertificate, AddNOC (all checks of 11.18.6.7-8, admin ACL entry, IPK, PASE session bound to the fabric), UpdateFabricLabel, RemoveFabric; NOCs and ACL fabric-sensitive fields left out for other fabrics | **UpdateNOC: preconditions only, a valid update answers FAILURE** (the fabric table has no pending update yet); VID verification commands |
| Network Commissioning (11.9) | Ethernet feature: one connected network named after the interface; InterfaceEnabled kept | Wi-Fi, Thread |
| General Diagnostics (11.12) | NetworkInterfaces (`Config.NetworkInterfaces`, default the Ethernet interface by name), RebootCount (persisted, counted at `StartUp`), UpTime, TestEventTriggersEnabled false; TestEventTrigger answers CONSTRAINT_ERROR (no enable key); TimeSnapshot with PosixTimeMs null (no synchronized time); BootReason event (Unspecified) at `StartUp` | the optional attributes and fault events, DataModelTest |
| Access Control (9.10) | ACL read (fabric-filtered, fabric-sensitive fields dropped) and write (replace, append), limits; Group subjects as Group IDs in the attribute (CHIP AclStorage); AccessControlEntryChanged (9.10.9.1) for ACL writes, fabric-sensitive | Extension, ARL, the other events |
| Administrator Commissioning (11.19) | OpenCommissioningWindow (verifier checks), OpenBasicCommissioningWindow, RevokeCommissioning, the three attributes | |
| Group Key Management (11.2) | key set 0 (IPK from AddNOC) in KeySetRead / KeySetReadAllIndices, empty GroupKeyMap and GroupTable | groups, other key sets |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Fail-safe after PASE | 5.5 step 6: armed for 60 s | `Root.ArmForPASE` from the node's PASE callback | |
| ArmFailSafe(0), RevokeCommissioning | cleanup closes PASE sessions | the cleanup runs after the response is handed to the exchange | the response would otherwise be lost with its session (CHIP schedules it too) |
| Pending AddNOC across a restart | 11.10.7.2: behave as if the fail-safe expired | the fabric is never persisted before CommissioningComplete; ACL entries of a fabric missing from the table are dropped at start | an AddNOC cut short cannot leave an admin entry behind for a reused index |
| Revisions | | DataModelRevision 19, SpecificationVersion 0x01040200: the 1.4.2 data model the clusters are generated from | TC_DeviceConformance checks every cluster and device type revision against the claimed version |
| CapabilityMinima | 11.1.5.20: at least 3 and 3 | 3 CASE sessions and 3 subscriptions per fabric | |
| AdminVendorId | reserved values refused | 0 and 0xFFF5-0xFFFE give CONSTRAINT_ERROR | test vendors 0xFFF1-0xFFF4 stay usable |
| Fail-safe owner | 11.18.6.5, 11.18.6.8, 11.18.6.13: an armed fail-safe | CSRRequest, AddTrustedRootCertificate, AddNOC and UpdateNOC need the fail-safe armed for the accessing fabric, as CHIP (`IsFailSafeArmed(accessingFabric)`, OperationalCredentialsCluster.cpp:341, 472, 640, 760). Over PASE before AddNOC that is fabric 0; a window has one PASE session at a time, so it is the arming session | a CASE admin cannot use another commissioner's fail-safe |
| RemoveFabric of the fail-safe's fabric | | the fail-safe expires with its full cleanup (11.10.7.2.2), so a pending fabric is reverted and an open window answers PASE again | a bare disarm left the window advertised with no PASE responder |
| RemoveFabric over PASE | 6.6.6.3: a PASE subject is an implicit Administer; CHIP allows it | a PASE session may remove any fabric | as spec and CHIP; only someone with the passcode during an open window |
| AccessControlEntryChanged | 9.10.9.1: per added, changed, removed entry of a write by an Administrator | by position, as CHIP's ACL attribute writer: a list replace gives Changed where old and new lists both have an entry (even if equal), Added past the old list, Removed past the new one; an append gives one Added; LatestValue always set; the entry AddNOC creates is an Added change by its subject (PASE: passcode ID 0); none for entries dropped with a fabric | CHIP's events for a list write and for AddNOC (TC_ACL_2_6, TC_ACL_2_8) |
| Leave | 11.1.6.3: SHOULD before leaving a fabric | recorded by RemoveFabric (the command, or `Root.RemoveFabric` for the application) just before the fabric goes (not for a reverted pending fabric); not urgent. It never reaches the fabric that is leaving: its subscriptions end with it before a report; only other fabrics see it | the fabric's own subscriptions end with it |
| ShutDown | 11.1.6.2: SHOULD, delivered urgently on a best-effort basis | `Node.Close` records it and starts a report on every subscription at once, then ends them; retransmissions are lost | |

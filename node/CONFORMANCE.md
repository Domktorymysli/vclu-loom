# node conformance

The node is tested as a whole: a commissioner in memory (`node/commission_test.go`) runs the
steps of chip-tool's commissioning over IP (spec 5.5) against a node on the in-memory network
with a fake clock: PASE, ArmFailSafe, SetRegulatoryConfig, device attestation verified by our
own `cert.VerifyAttestation` against the CHIP test PAA and CSA CD signing key 001 with the CHIP
development DAC/PAI/CD (`devcreds`), CSRRequest with the NOCSR checked by
`cert.VerifyNOCSR`, AddTrustedRootCertificate, AddNOC, CASE from the admin's own fabric,
CommissioningComplete, a Basic Information read over CASE, and a restart from the same store
followed by CASE and a read. The interop check against chip-tool itself is `contract/m1`.

| Section | Test |
|---|---|
| 5.5 commissioning over IP end to end; restart keeps the fabric | TestCommissioningEndToEnd |
| 11.10.7.2.2 fail-safe expiry after AddNOC: fabric, ACL entry and PASE session gone, the window reopens PASE | TestSpecFailSafeExpiryReverts |
| 11.10.7.2 a restart during the fail-safe behaves as an expiry | TestSpecRestartDuringFailSafe |
| 5.5 step 6, 11.10.7.2, 11.18.6.1/5/8/13 errors: FAILSAFE_REQUIRED, MissingCsr, InvalidNOC, InvalidPublicKey, CONSTRAINT_ERROR, INVALID_COMMAND | TestSpecCommissioningErrors |
| 11.10.7.2 BusyWithOtherAdmin; 11.19.8.2-3 open and revoke a basic window (timed); 9.10.6.1 ACL read; 11.18.6.12 RemoveFabric of the accessing fabric | TestSpecAfterCommissioning |
| 5.5.1 / CM100 20 failed PASE attempts counted across responders of one window (securechannel requirement on the node) | TestSpecPASEFailuresCarried |
| 5.4.2.3.1 the window opened at start closes after 15 minutes; timeouts outside 3 to 15 minutes refused; a window re-opened after 20 failed attempts starts a fresh count | TestSpecInitialWindowTimeout, TestWindowTimeoutBounds, TestReopenWindowAfterPASEFailures |
| wildcard read of endpoint 0: every cluster answers | TestSpecReadRootEndpoint |
| 11.1.6.1 StartUp after boot, 7.14.1.1 its number grows across a restart, 8.5 a NodeLabel write from another CASE session reported to a subscriber (min 1, max 10) and liveness at the max interval, 9.10.9.1 AccessControlEntryChanged for the writer's fabric, 11.1.6.2 ShutDown sent to an urgent subscriber at `Close`, 11.1.6.3 Leave on RemoveFabric, the fabric's subscriptions and fabric-sensitive events gone | TestSpecNodeEventsAndSubscriptions |
| Dimmable Light on endpoint 1 (`devices`): Descriptor of 0 and 1 (TC_DESC_2_1 1a/1b) | TestLightDescriptor |
| Test_TC_OO_2_1/2_2, LVL_2_1/3_1/4_1/5_1/6_1, I_2_2, G_2_1 YAML steps without user prompts, over CASE, waits on the fake clock | TestYAMLOnOff ... TestYAMLGroups |
| OnOff and CurrentLevel survive a restart; outputs get the restored state at start | TestLightPersistsAcrossRestart |
| Remove: timers stop, stored state deleted, PartsList change reported, a reused ID starts clean; Close stops application timers | TestLightRemove |
| Add, Report and Remove from another goroutine through the loop (-race) | TestLightAddFromOtherGoroutine |
| 8 deferred invokes from one session (a scene of 8 bridged lights) all SUCCESS with the default limits; `Config.MaxPendingInvokesPerSession` lowers the limit (BUSY past it, 8.2.5.3 step 4.c) | TestSceneOfEightDeferredInvokes, TestPendingInvokesPerSessionConfig |
| 8.5 a subscriber (min 0) gets OnOff after Toggle and after an application Report; a 10 s fade gives at most 13 CurrentLevel reports, the last one 1 (quiet steps, 7.7.8) | TestLightSubscription |
| 9.5.6.4 PartsList of endpoint 0 reported after Remove and Add; a concrete path into the removed endpoint reports UNSUPPORTED_ENDPOINT, a wildcard one drops it; after Add both report the endpoint again | TestLightPartsListReported, TestLightRemoveSubscriptions |
| 9.2.11 ConfigurationVersion grows with `ConfigurationChanged` and survives a restart | TestSpecConfigurationVersion |
| 11.18.6.12 `Node.RemoveFabric` (the application's remove): as the command, Leave (11.1.6.3) seen by the other fabric's subscriber, the fabric's ACL, sessions and subscription gone, the other fabric unaffected; unknown index ErrNotFound; after the last fabric no window until `OpenCommissioningWindow`; from another goroutine through the loop | TestRemoveFabric, TestRemoveFabricFromOtherGoroutine |
| 4.3.1, 4.3.1.3 _matterc._udp with _L/_S/_V/_T/_CM and D, VP, CM, DT while the window is open; 4.3.2 _matter._tcp from AddNOC (11.18.6.8 step 6); goodbyes on window close and RemoveFabric (over mdns.MemNetwork) | TestSpecMDNSRecords |

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Commissioning window at start | 5.4.2.3.1: at least 3 and at most 15 minutes; 5.4.2.2: re-opened by a user action | opened when the node has no fabric for `Config.WindowTimeout` (15 minutes by default, 3 to 15 accepted); the application re-opens it with `OpenCommissioningWindow`, also after 20 failed PASE attempts closed it | no Extended Announcement (5.4.2.3.3): the advertisement carries VID and PID |
| Last fabric removed | 11.18.6.12 item 1 deletes the node's Matter data; nothing reopens the window. connectedhomeip `Server::ServerFabricDelegate::OnFabricRemoved` does not open one (only at `Server::Init` with no fabric); some platform examples factory-reset (silabs `BaseApplication.cpp`) | no window until the next start or `OpenCommissioningWindow` | a removal from a phone must not leave the node open to anyone nearby; the application decides |
| Advertising | 4.3 | through the `Advertiser` interface: `MDNS` over an `mdns.Responder`, or `NopAdvertiser`. The operational record appears at AddNOC, not CommissioningComplete (11.18.6.8 step 6), and goes with a reverted or removed fabric. No IC key (4.3.2.7 is for NFC commissioning) and no SII/SAI keys (defaults apply) | |
| Session parameters | 4.13.1 | MRP defaults plus DataModelRevision 21, InteractionModelRevision 13, SpecificationVersion 1.6.1, MaxPathsPerInvoke 1 in PASE and CASE | the revisions we implement |
| Time | 3.5.6 | no trusted time: Last Known Good Time from `Config.BuildTime` and committed fabrics | as `fabric` |
| Events and subscriptions | 7.14, 8.5 | one `im.EventStore` over the node's store (event number epoch persisted); subscriptions end with their session (`session.Manager.OnClose`) and fabric (`fabric.Table.OnRemove`); the server checks data versions after every request and after a fail-safe expiry; the application calls `Node.CheckVersions` or `Node.MarkDirty` after changing attributes outside a request, and logs its own events through `Node.Events` | |

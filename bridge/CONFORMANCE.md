# bridge conformance

Source: Matter Core Specification 1.6.1, 9.12 Bridge for non-Matter devices, 9.2.10 Dynamic Endpoint
Allocation, 9.2.11 Node Configuration Changes, 9.2.7.3 and 9.2.8 PartsList rules, 9.13 Bridged Device
Basic Information (the cluster itself: `behaviors/bridgedinfo`); Device Library 1.4.2 Aggregator
(0x000E rev 2) and Bridged Node (0x0013 rev 3). connectedhomeip counterpart: `examples/bridge-app/linux`
(`AddDeviceEndpoint`, `RemoveDeviceEndpoint`), commit `3e201930`.

| Section | Test |
|---|---|
| 9.12.2, Figure 66: endpoint 0 lists every endpoint, the Aggregator the bridged ones; 9.12.2.3 DeviceTypeList = device type + Bridged Node, Bridged Device Basic Information in ServerList, empty PartsList | TestSpecComposition |
| 9.2.10 numbers count up from the highest ever used, a removed number is not given to another device, numbers survive a restart whatever the order of Add, a lost counter continues above every stored number | TestSpecDynamicEndpointAllocation |
| 9.2.10 wrap-around to the lowest number never given | TestSpecEndpointWrapAround |
| 9.12.6 ConfigurationVersion grows when the set changes, not when the same set is declared after a restart | TestSpecConfigurationVersion |
| 9.12.7 names: a controller's NodeLabel survives a restart while the application's name is unchanged; a new name wins; Rename | TestNames |
| 9.13.5.3 UniqueID stable across restarts, changes with a factory reset, not the application's key | TestUniqueID |
| 9.13.5.2, 9.13.7.2 Reachable and ReachableChanged | TestReachable |
| Prune of devices not declared again; errors and limits | TestPrune, TestErrors, TestAggregatorEndpoint |
| a failed Add stores nothing Active; records on the Aggregator's or a shared endpoint are skipped at load, so Prune never deletes a live endpoint's state | TestAddFailureStoresNothing, TestLoadSkipsTakenEndpoints |
| 9.12.4.1 the bridge forwards commands; creating or restoring a bridged light drives no output and applies no StartUp* attribute, a command still does | TestCreationDoesNotDriveOutputs |
| 100 Dimmable Lights: bounded allocation and live heap per device | TestHundredDevices |

Over the whole stack in memory (`node/bridge_test.go`, a commissioned node and a controller over CASE):
a subscriber to both PartsLists, ConfigurationVersion and the bridged NodeLabel/Reachable sees runtime
Add (PartsLists and ConfigurationVersion in one report, 9.2.11; the new device's attributes through the
wildcard), Rename, Reachable false with the ReachableChanged event, Remove; a command reaches a device
added after the subscription (TestBridgeRuntimeChanges); endpoints after a restart and Prune
(TestBridgeRestart); a wildcard read of everything over 100 devices in report messages within
MaxPayload, more than MaxReadPaths paths PATHS_EXHAUSTED (TestBridgeWildcardReadHundred); a sensor
reading reaches a subscriber (TestBridgeSensorReport). Commands to bridged devices go through the
deferred path (`node/bridge_defer_test.go`): a plug answers after its callback (TestBridgeDeferredAnswer),
a failing callback answers FAILURE and reverts OnOff (TestBridgeDeferredFailureReverts), a device with
Reachable false gets FAILURE at once for commands and writes and its callback is not called
(TestBridgeUnreachableFails, TestThermostatUnreachable).
Interop with chip-tool: `contract/m3-bridge`.

## Deliberate choices

| Where | Spec / CHIP | Us | Why |
|---|---|---|---|
| Numbers of removed devices | 9.2.10: not reused for another exposed entity | kept with the device's key forever: the same device added again gets its old number | Apple/Google rooms and automations hang on the number (vclu's HomeKit aid_store does the same) |
| Persistence | 9.2.10 SHALL survive reboot; CHIP's example does not store | `bridge.dev.<hash of key>` records and `bridge.next`, written before the endpoint appears | |
| Declared set at start | | the application adds its devices at each start; devices of the last run not added are absent and keep their state until `Prune` removes it | the node cannot know when the application has declared everything |
| Factory reset | 9.13.5.3: UniqueID SHALL change with it | the application wipes the whole store (the bridge records and salt with the fabrics); the library has no partial reset | a new salt gives new UniqueIDs, numbering starts again at 2 |
| Running out of numbers | 9.2.10 wrap-around | numbers are never freed: at most 65534 distinct UniqueIDs over the store's life (minus native endpoints and the Aggregator); past that `Env` answers ErrNoNumber | removed devices keep their numbers (decided) |
| UniqueID attribute | 9.13.5.3: SHALL change with a factory reset | HMAC-SHA-256 of the application's key under a random salt stored with the bridge, 32 hex characters | the key (a CLU serial and object) stays private and the value goes with the store |
| Limit | CHIP_DEVICE_CONFIG_DYNAMIC_ENDPOINT_COUNT, 16 in bridge-app | `Config.MaxDevices`, default 256 | no static table; bounds memory and PartsList |
| Aggregator | | endpoint 1 unless `Config.Aggregator`; stored at the first start; native endpoints of the application go below it | |
| Commands to an unreachable device | 9.13.5.2: Reachable only tells a client that communication might fail; nothing about refusing. connectedhomeip bridge-app (examples/bridge-app/linux/main.cpp:583, `emberAfExternalAttributeWriteCallback`) answers FAILURE when the device is not reachable | FAILURE at once for every command and attribute write of the device's clusters (a thermostat's setpoint is a write); reads pass | no callback that is known to hang until the 5 s timeout; the controller learns at once |
| Identify on the Aggregator, Actions cluster (EndpointLists, rooms) | SHOULD (9.12.2.5, 9.12.2.1) | not served | later |
| Outputs at creation | StartUpOnOff and StartUpCurrentLevel set the state at a device's power-up; connectedhomeip bridge-app keeps bridged state in the application (`main.cpp:90-98`, external attribute storage) and has no start-up behaviour | `Env` marks the endpoint `Bridged`: On/Off and Level Control load the stored value but neither drive the output nor apply StartUp* at creation; the attributes stay readable and writable | a bridge start is not the bridged device's power-up: it would switch every exposed lamp; the application reports the real state |
| Power Source | 9.12.2.3: only when known | not served | vclu does not know mains/battery state |

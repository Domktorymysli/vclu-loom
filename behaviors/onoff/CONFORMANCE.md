# behaviors/onoff conformance

Source: Application Cluster Specification 1.6.1, 1.5 On/Off (the PDF text is not in the repo;
behaviour and statuses follow connectedhomeip `OnOffCluster.cpp` and `OnOffLightingCluster.cpp`
at commit `3e201930`, data model from `data_model/1.4.2/clusters/OnOff.xml`).

Ported tests (`chip_test.go`, each test names the CHIP file and line), all passing:

| CHIP test | Port |
|---|---|
| TestOnOffCluster.cpp: TestAttributesList, TestAcceptedCommands, TestReadAttributes, TestCommands, TestNoPersistenceUseDefaultsOnStartup, TestPersistence, TestDefaultValue, OffOnly (3), TestMultipleDelegates (no RemoveDelegate), scene tests (6) | TestCHIPBaseMetadata ... TestCHIPSceneTransition |
| TestOnOffLightingCluster.cpp: 31 of 31 cases (startup, setters, OnWithTimedOff, OffWithEffect, timers, reporting of OnTime/OffWaitTime, GlobalSceneControl, StartUpOnOff writes) | TestCHIPLighting* ... TestCHIPTimedOn |

Over the whole stack: `node/light_test.go` runs the steps of Test_TC_OO_2_1.yaml and
Test_TC_OO_2_2.yaml without user prompts; `contract/m2-light` runs chip-tool.

| Implemented | Not implemented |
|---|---|
| OnOff (persisted), Lighting: GlobalSceneControl, OnTime, OffWaitTime, StartUpOnOff (persisted, applied at start unless `Config.OTA`), Off/On/Toggle, OffWithEffect, OnWithRecallGlobalScene, OnWithTimedOff; OffOnly | DeadFrontBehavior feature; effect variants are passed to `Config.Effect`, not animated |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| Delegates | OnOffDelegate OnOnOffChanged/OnOffStartup | `Config.Output` (outside the loop, latest value) plus `OnChange` listeners on the loop | the application runs outside the loop (architecture decision 1) |
| Countdown changes | no attribute-change notice, no data version bump | data version bumped, change marked quiet | 7.10.3: the version changes with the data |
| `Report` | none | sets OnOff from the application, no output, no listeners | a state seen by the hardware is not echoed back |
| Command response | SUCCESS when the attribute changed | after `Config.Output` returned: SUCCESS, FAILURE (or the error's status), TIMEOUT past `im.DefaultInvokeTimeout`; a failed value reverts OnOff to the last confirmed one as `Report` would (`endpoint.Env.Command`) | decisions of 14.12.2026 (docs/notes/app-api.md) |
| Invoke of a command not accepted | IM refuses | the server also refuses (UNSUPPORTED_COMMAND) | direct calls in tests |

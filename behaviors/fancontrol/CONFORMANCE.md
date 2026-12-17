# behaviors/fancontrol conformance

Source: Application Cluster Specification, 4.4 Fan Control (data_model 1.4.2, cluster revision 5).
The PDF text is not in the repo: section numbers and rules below come from the 1.4.2 XML and the
spec descriptions matter.js generates from the spec (`packages/model/src/standard/resources/
fan-control.resource.ts`). The text of Percent Rules (4.4.6.3.1) and Speed Rules (4.4.6.6.1) is not
in either; the mapping follows connectedhomeip `FanControlCluster.cpp` (commit `3e201930`), and
rs-matter's `fan_control.rs` maps the same way. Step follows `examples/all-clusters-app/
all-clusters-common/src/fan-stub.cpp` with MultiSpeed and the example of 4.4.7.1 without it.

## Tests

Ported from TestFanControlCluster.cpp (`chip_test.go`, 50 cases): 39 ported and passing, 4
disagree (:619, :627, :646, :654: CHIP answers INVALID_IN_STATE for a FanMode outside
FanModeSequence, 4.4.6.1 asks CONSTRAINT_ERROR; CHIP's own TODO points at matter-test-scripts#780,
and TC_FAN_3_1 accepts both), 7 not applicable: Rocking, Wind and AirflowDirection (:694, :706,
:715, :727, :736, :878; not implemented, :676 and :685 check the attributes are absent) and
NestedSetPercentFromDelegate (:767; the Output runs outside the loop, it cannot re-enter a write).

From the certification tests: TC_FAN_3_1's progression checks (PercentSetting 1..100 and back,
FanMode Off..High and back, every attribute monotonic) and TC_FAN_3_5 parts 2-9 (Step) in
`chip_test.go`; TC_FAN_2_1 and Test_TC_FAN_2_2 over the stack in `node/fan_test.go`. Our own edge
cases are in `edge_test.go` and `node/fan_test.go`; `FuzzFan` sends arbitrary writes and Steps.

## Requirements

| Spec | Requirement | Where |
|---|---|---|
| 4.4.4 | FeatureMap: MultiSpeed with `SpeedMax`, Auto exactly for the Auto sequences, Step; no Rocking, Wind, AirflowDirection | TestCHIPFeatureMap |
| 4.4.6, XML conformance | FanMode, FanModeSequence, PercentSetting, PercentCurrent always; SpeedMax, SpeedSetting, SpeedCurrent with MultiSpeed only | TestCHIPAttributeList, TestReadUnsupported |
| 4.4.5.6 | FanModeSequence: one of 0, 1, 5 without Auto, 2, 3, 4 with it | TestCHIPFeatureMap, node TestFanAttributes |
| 4.4.6.1 | FanMode: Low only for sequences below 4, Medium only for 0 and 2; a mode outside the sequence or unknown is CONSTRAINT_ERROR | TestCHIPModeSequence, TestCHIPWriteFanMode, node TestFanWrite |
| 4.4.5.5, 4.4.6.1 | deprecated On is High, Smart is Auto where the fan has it, else High | TestCHIPDeprecatedModes |
| 4.4.6.1 | a FanMode write sets PercentSetting and SpeedSetting (Off 0, Low 33, Medium 66, High 100, Auto null); the mode the fan is in changes nothing | TestModeToSetting, TestSameModeAndReporting |
| 4.4.6.1 (nonVolatile) | FanMode persisted; a stored mode the sequence lacks starts as Off | TestCHIPStartupRestoresFanMode, TestCHIPStartupInvalidFanMode, node TestFanRestart |
| 4.4.6.2 (fixed) | FanModeSequence read-only | TestReadUnsupported |
| 4.4.6.3 | PercentSetting 0..100, above CONSTRAINT_ERROR; null in Auto; a null write changes nothing (INVALID_IN_STATE outside Auto, SUCCESS in it) | TestCHIPWritePercentSetting, TestNullWrites |
| 4.4.6.3.1 | a PercentSetting write sets FanMode (0 Off; thirds or halves of the sequence's speed modes) and SpeedSetting (ceil(SpeedMax·p/100)) | TestPercentToMode, TestPercentBoundaries, TestCHIPSpeedAndPercent |
| 4.4.6.4, 4.4.6.7 | PercentCurrent and SpeedCurrent are the speed the fan runs at: they follow a setting the fan took (0 for Off), not a pending one; in Auto only ReportCurrent moves them | TestCurrentsFollow, TestReportCurrentWhilePending, TestReportWhilePending |
| 4.4.6.5 | SpeedMax 1..100, fixed | TestSpeedMaxClamped, node TestFanAttributes |
| 4.4.6.6, 4.4.6.6.1 | every SpeedSetting 0..SpeedMax accepted and read back; above CONSTRAINT_ERROR; it sets PercentSetting (floor(s·100/SpeedMax)) and FanMode; null as for PercentSetting | TestSpeedRoundTrip, TestCHIPWriteSpeedNull, TestNullWrites |
| 4.4.7.1 | Step only with the Step feature; an unknown Direction is CONSTRAINT_ERROR; Wrap (4.4.7.1.2) and LowestOff (4.4.7.1.3, default true) as fan-stub.cpp | TestCHIPStepFeature, TestFAN35Step |
| 7.7, 8.5 (reporting) | every change of a setting or current is reportable (none is quiet), only attributes that moved; a revert is reported | TestSameModeAndReporting, TestPendingThenFail, node TestFanFailedWriteReverts |
| Device Library, Fan 0x002B rev 3 | Identify, Groups and Fan Control servers; On/Off optional, not served | devices TestDeviceLibrary |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| Output | `Delegate::OnFanDriveStateChanged` on the loop | `Config.Output(Setting)` outside the loop, latest value | architecture decision 1 |
| PercentCurrent, SpeedCurrent | the application sets them; FanMode Off zeroes them at once | follow a setting the Output accepted (Off included), unless a newer setting or a Report came meanwhile; `ReportCurrent` for the rest | 4.4.6.4: the speed the fan actually runs at; one call for vclu |
| Write answer | SUCCESS when accepted | the same; a failed Output then reverts FanMode, PercentSetting and SpeedSetting to the last setting the fan took | the IM holds invoke responses only (`im.Context.Defer`), not writes |
| Step answer | the delegate's status | after the Output returned (`endpoint.Env.Command`): FAILURE and the revert when it failed, TIMEOUT after `InvokeTimeout` | as the other commands (docs/notes/app-api.md) |
| Step without MultiSpeed | the delegate decides | the next speed mode of the sequence | the example of 4.4.7.1; rs-matter does the same |
| FanMode outside the sequence | INVALID_IN_STATE | CONSTRAINT_ERROR | 4.4.6.1 |
| PercentSetting at start | 0, then the side effects of the restored FanMode | the stored value when it maps to the stored FanMode, else those side effects | a 40 % fan stays at 40 % after a restart, not 33 % |
| Low on Off/Low/High | 33 | 33 | as CHIP; rs-matter sets 50 (the top of Low's half); both map back to Low |

## Other implementations (read, nothing copied)

| Implementation | What it tests that we did not | Taken |
|---|---|---|
| connectedhomeip `FanControlCluster.cpp`, TestFanControlCluster.cpp | delegate re-entrancy (:767) | not applicable |
| connectedhomeip TC_FAN_2_1, 3_1, 3_2, 3_5, Test_TC_FAN_2_2 | as listed above; TC_FAN_3_2 (SpeedSetting sweep) runs only against the DUT | in `contract/certtests/bridge-*.txt` |
| connectedhomeip TC_FAN_2_3, 2_4, 3_3, 3_4, Test_TC_FAN_2_5, 3_6 | Rocking, Wind, AirflowDirection | out of scope |
| connectedhomeip TC_FAN_4_1 | On/Off on the fan endpoint: Off zeroes the currents and keeps the setting | out of scope (no On/Off server on the Fan) |
| matter.js `FanControlServer` and FanControlTest.ts | no cluster logic (FanMode defaults to Off); the tests only start a node with the cluster | nothing to take |
| rs-matter `fan_control.rs` | speed/percent round trip for every SpeedMax; a same-mode write keeps the percent; a write reports only what moved; Off zeroes the currents at once; a refused setting is INVALID_IN_STATE; a fan that refuses the restored setting is switched off; configuration checks (SpeedMax below the number of speed modes) | the first three (TestSpeedRoundTrip, TestSameModeAndReporting); the others differ by design: our Output answers later, so a refusal reverts instead of failing the write, the currents wait for the fan, and an inconsistent SpeedMax is the application's choice |

# behaviors/windowcovering conformance

Source: Application Cluster Specification 1.6.1, 5.3 Window Covering, and Device Library, Window
Covering device type (the PDF text is not in the repo; behaviour follows connectedhomeip
`WindowCoveringCluster.cpp` at commit `3e201930`, data model from
`data_model/1.4.2/clusters/WindowCovering.xml` and `device_types/WindowCovering.xml`, as the other
behaviors). What is implemented is the 1.4.2 data model: cluster revision 6, device type revision 4.
Cluster revisions 7 and 8 (1.6.1) remove AbsolutePosition and the P quality; neither changes what
is served here. Section numbers follow the 1.4+ layout (5.3.4
Features, 5.3.5 Data Types, 5.3.6 Attributes, 5.3.7 Commands); the requirements below are
written in our words and cite the attribute or command by name.

## Tests

| Source | Where | Cases |
|---|---|---|
| CHIP `TestWindowCoveringCluster.cpp` | `chip_test.go` | 26 of 26; two deliberately differ (below) |
| CHIP `Test_TC_WNCV_2_1`–`2_5`, `3_1`–`3_5`, `4_1`–`4_5` (YAML) | `node/cover_test.go`, over the whole stack, simulated motor on the fake clock | every step without a user prompt; 4_5's reboot is a restart over the same store |
| CHIP `Test_TC_WNCV_6_1`, `7_1` | — | client side (the DUT sends commands); not applicable |
| CHIP python tests | — | none for WNCV at `3e201930` |
| matter.js `WindowCoveringServerTest.ts` | `edge_test.go` TestReporting, TestShutterType | the OperationalStatus sequence for Down, Up, Stop; Shutter with LF, TL, not both |
| ours | `edge_test.go`, `report_test.go`, `node/cover_bridge_test.go` | the cases below |

Our own cases: a command while moving (reverses the direction), Stop in the middle of a move
(again: no change), target equal to current (no motion, nothing reported), tilt-only and lift-only
configurations (UNSUPPORTED_COMMAND for the other axis, reports of it ignored), no PositionAware
(GoTo is a direction, Stop clears reported motion), Mode/ConfigStatus/motion lock for every
command, lock before range check, ranges and the rounded-down Percentage, every change reportable
and none quiet, a Report while a command waits; over the stack for a bridged covering: the answer
waits for the callback, a second command while the first waits (only the newer position reaches
the callback, both answered with its outcome), FAILURE reverts target and status, TIMEOUT then a
late failure reverts, Reachable false answers FAILURE at once without a callback, a restart keeps
the endpoint number and the stored position (shown until the application reports).

## Requirements

| Requirement | Spec | Status | Test |
|---|---|---|---|
| At least one of Lift, Tilt; PositionAwareLift needs Lift, PositionAwareTilt needs Tilt | 5.3.4 | checked at New | TestCHIPStartupAndConfigChecks |
| AbsolutePosition | 5.3.4 | not supported (provisional in 1.4.2, removed in cluster revision 7) | — |
| Mandatory attributes Type, ConfigStatus, OperationalStatus, EndProductType, Mode | 5.3.6 | yes | TestCHIPAttributesList |
| Target/CurrentPosition{Lift,Tilt}Percent100ths mandatory with LF&PA_LF / TL&PA_TL | 5.3.6 | yes | TestCHIPAttributesList |
| CurrentPosition{Lift,Tilt}Percentage optional with the PA feature; NumberOfActuations{Lift,Tilt} optional with LF / TL; SafetyStatus optional | 5.3.6 | yes, by Config (the device exposes the percentages) | TestCHIPAttributesList, TestCHIPOptionalAttributes |
| UpOrOpen, DownOrClose, StopMotion mandatory; GoToLiftPercentage with LF (mandatory with PA_LF), GoToTiltPercentage with TL | 5.3.7 | yes | TestCHIPAcceptedCommands |
| Type consistent with the features (lift-only, tilt-only, lift and tilt types) | 5.3.6 Type | checked at New | TestCHIPStartupAndConfigChecks, TestShutterType |
| EndProductType consistent with Type | 5.3.5 EndProductTypeEnum | not checked: the 1.4.2 XML has no value conformance and CHIP does not check; matter.js does | — |
| Positions in percent100ths, 0 open to 10000 closed; null while unknown | 5.3.6, 7.19.2 | yes; Report over 10000 is an error | TestRangesAndPercentage, TestCHIPReadNullablePositionRoundTrip |
| Percentage = Percent100ths / 100 (rounded down) | 5.3.6 | yes, derived | TestRangesAndPercentage |
| GoTo*Percentage over 10000: CONSTRAINT_ERROR | 5.3.7 | yes (after the lock check, CHIP's order) | TestCHIPGoToLiftPercentage, YAML 4_3/4_4 |
| GoTo*Percentage without PA: 0 opens, anything else closes | 5.3.7 | yes (CHIP) | TestWithoutPositionAware |
| UpOrOpen/DownOrClose set the PA targets to 0/10000 and move every axis | 5.3.7 | yes | TestCHIPUpOrOpenDownOrClose, YAML 3_1/3_2 |
| StopMotion stops, targets become the current positions | 5.3.7 | yes | TestStopMidMove, YAML 3_3 |
| OperationalStatus: per-axis 2-bit fields (stopped, opening, closing), global field = lift's when it moves, else tilt's | 5.3.5 OperationalStatusBitmap, 5.3.6 | yes | TestSingleAxisConfigs, TestStopMidMove, YAML 3_1/3_2 anyOf |
| Moving while target ≠ current, stopped when the position reaches the target | 5.3.6 | yes (CHIP rule), plus ReportLiftMotion/ReportTiltMotion from the application | TestCommandMotionAndArrival |
| ConfigStatus: Operational unless Maintenance or Calibration, LiftMovementReversed follows Mode, PositionAware bits follow the features | 5.3.6 | yes, derived and persisted | TestCHIPStartupDerivesConfigStatus, TestModeAndConfigStatus |
| Mode writable (Manage), bits above 3 CONSTRAINT_ERROR; Maintenance wins over Calibration | 5.3.6 Mode | yes (CHIP) | TestCHIPWriteModeConstraint, TestModeAndConfigStatus |
| Commands in maintenance BUSY, in calibration FAILURE | 5.3.6 Mode, 5.3.7 | yes, every motion command | TestCHIPMotionLock, TestModeAndConfigStatus, YAML 2_3 |
| Non-volatile: CurrentPosition*, Mode, ConfigStatus, NumberOfActuations* | 5.3.6 (XML persistence) | yes | TestCHIPPersistenceRoundTrip, TestYAMLWindowCoveringRestart, TestBridgedCoverRestart |
| Reporting: positions, targets, OperationalStatus reportable on change; no Quieter Reporting in 1.4.2 (the P quality was removed in revision 8) | 5.3.6 | every change reportable, none quiet, unchanged values not reported | TestReporting |
| Device type 0x0202 rev 4: Identify M, Groups (Active), Window Covering M; no Scenes Management | Device Library, Window Covering | Identify, Groups, Window Covering | devices TestDeviceLibrary |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| Command response | SUCCESS; a failed HandleMovement is logged only | after the motor callbacks returned; an error answers FAILURE and the axis shows what the application last reported: target = current position, motion as last reported (Stopped by default); a failed StopMotion shows the motion reported before it | decisions of 14.12.2026 (docs/notes/app-api.md) |
| StopMotion | the delegate answers at once; CHIP_ERROR_IN_PROGRESS keeps the target | the target becomes the current position at once; a covering still coasting reports Closing/Opening and positions, and `ReportLiftMotion(Stopped)` sets the target where it stopped | the callback runs outside the loop (architecture decision 1) |
| StopMotion without PA | OperationalStatus untouched | the axis shows stopped (as matter.js) | nothing else would clear a reported motion |
| Targets at start | null | the stored current positions (as matter.js) | a covering at rest is where it is |
| Motion | OperationalStatus only from target and current | also per-axis motion reports from the application: a covering moved at the wall moves towards the end it goes to; while a command of that axis waits for its callback, motion reports are recorded but not applied (a stale Stopped must not erase the command's target) | bridged coverings (vclu) are moved outside Matter |
| Without PositionAware | position kept and stored internally | no position, target, persistence or notification (the attributes do not exist); a failed move only restores the motion | review of PR #5 |
| Positions while moving | stored at every change | written at most once per `endpoint.SaveDelay`, at once when stopped | flash wear |

## Other implementations (read, no code copied)

| | connectedhomeip `WindowCoveringCluster.cpp` | matter.js `WindowCoveringServer.ts` | us |
|---|---|---|---|
| Targets at start | null | current | current |
| Failed motor | logged, SUCCESS | `handleMovement` runs as a background worker, the command is already SUCCESS | FAILURE, revert |
| Maintenance/Calibration unsupported | always accepted | CONSTRAINT_ERROR on the Mode write when not supported | always accepted (CHIP; TC 2_3 needs both) |
| Calibration | delegate told; commands FAILURE until Mode cleared | `executeCalibration` before the next move | Config.Mode told; commands FAILURE (CHIP) |
| NumberOfActuations | set by the application | incremented on every movement | set by the application |
| EndProductType vs Type | not checked | value conformance checked at creation | not checked |
| Direction of a non-PA GoTo | 0 open, else close | same | same |

rs-matter has no Window Covering cluster (checked 17.12.2026).

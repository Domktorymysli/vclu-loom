# behaviors/thermostat conformance

Source: Application Cluster Specification 1.4.2, 4.3 Thermostat, and the Device Library's
Thermostat device type (0x0301). The PDF text is not in the repo: conformance, access, qualities,
defaults and types below come from `data_model/1.4.2/clusters/Thermostat.xml` (cluster revision 9)
and `device_types/Thermostat.xml` (revision 4); the rules the XML leaves to the text (`<desc/>`
constraints) are cited by attribute in 4.3 as the architecture notes do (section numbers
approximate), and checked against connectedhomeip and its certification tests. Setpoint, limit
and deadband rules follow connectedhomeip `Setpoints.cpp`, `ThermostatClusterHeatingSetpoints.cpp`,
`ThermostatClusterCoolingSetpoints.cpp`, `ThermostatClusterSetpointsBase.cpp`,
`ThermostatClusterBase.cpp` and `ThermostatClusterWrite.cpp` at commit `3e201930`, and the model
the certification tests use (`src/python_testing/support_modules/tstat_utils.py`).

Scope: features HEAT, COOL and AUTO in the combinations 4.3 allows: heating, cooling, both, both
with AUTO. Occupancy, setback, presets, schedules, atomic writes, ThermostatRunningMode and the
Thermostat User Interface Configuration cluster are not implemented.

## Requirements

| ID | Requirement (source) | Where | Tests |
|---|---|---|---|
| R-FEAT | at least one of HEAT, COOL (4.3 features, O.a+); AUTO makes both mandatory; SCH disallowed by the device type; features not implemented refused | New, Config.Features | TestCHIPClusterRevisionAndFeatureMap, TestCHIPFeatureMapAuto, TestConfigCooling, TestEdgeFeatureGating |
| R-ATTR | mandatory: LocalTemperature, ControlSequenceOfOperation, SystemMode; HEAT: OccupiedHeatingSetpoint (M), Abs/Min/MaxHeatSetpointLimit (O, served); COOL: OccupiedCoolingSetpoint (M), Abs/Min/MaxCoolSetpointLimit (O, served); AUTO: MinSetpointDeadBand (M); optional ThermostatRunningState with Config.RunningState; nothing of OCC, SCH, SB, PRES | `serves` | TestCHIPAttributeList, TestCHIPAttributeListCooling, TestEdgeAccess, TestEdgeFeatureGating |
| R-CMD | SetpointRaiseLower mandatory; schedule and preset commands not accepted | Info.Accepted | TestCHIPAttributeList, TestEdgeRaiseLowerBoundaries |
| R-ACCESS | setpoints write Operate; limits, ControlSequenceOfOperation, SystemMode write Manage; Abs limits fixed; MinSetpointDeadBand read-only here (write optional in 1.4.2); nothing timed | generated metadata | TestEdgeAccess, TestCHIPMinSetpointDeadBand |
| R-UNIT | temperatures int16 in 0.01 °C, -27315..32767 (data model "temperature"); MinSetpointDeadBand SignedTemperature int8 in 0.1 °C, 0..127, default 20; SetpointRaiseLower Amount int8 in 0.1 °C | decodeTemperature, raiseLower, MinSetpointDeadBand | TestEdgeSetpointWriteBoundaries, TestEdgeCoolSetpointBoundaries, TestEdgeRaiseLowerBoundaries, TestCHIPMinSetpointDeadBand |
| R-LT | LocalTemperature null when no reading, else the measured value | SetLocalTemperature, Report* | TestCHIPLocalTemperature, TestEdgeLocalTemperature, TestThermostatLocalTemperatureNull, TestThermostatRestart |
| R-LIM | per feature: AbsMin ≤ Min ≤ Max ≤ AbsMax; defaults heat 700..3000, cool 1600..3200 (each limit its own); with AUTO, AbsMaxHeat + deadband and AbsMinCool − deadband within int16; user limits default to the absolute ones; a limit outside the absolute ones CONSTRAINT_ERROR; a minimum written above the maximum drags it along and the other way round (4.3 Abs/Min/Max*SetpointLimit; CHIP FixUserLimits) | setLimit, fixUserLimits, load | TestCHIPAbsAndMinMaxLimits, TestCHIPAbsAndMinMaxLimitsCooling, TestCHIPPythonHeatLimitWrites, TestCHIPPythonCoolingSteps, TestEdgeLimitOrdering, TestConfigLimits, TestConfigLimitDefaults, TestConfigLimitDefaultsCooling, TestEdgeRestart |
| R-SP-RANGE | each occupied setpoint within its user limits; a write outside is CONSTRAINT_ERROR and changes nothing; defaults 2000 and 2600; a limit change clamps the setpoint | setSetpoint, fixRange | TestCHIPPythonOccupiedHeatingSetpointWrites, TestCHIPPythonCoolingSteps, TestEdgeSetpointWriteBoundaries, TestEdgeCoolSetpointBoundaries, TestEdgeReportOutsideLimits, TestEdgeReportCooling |
| R-DEADBAND | with AUTO: OccupiedCoolingSetpoint − OccupiedHeatingSetpoint ≥ MinSetpointDeadBand, MinCool − MinHeat ≥ it and MaxCool − MaxHeat ≥ it (4.3 MinSetpointDeadBand, the setpoint and limit constraints); a write that breaks it moves the other side, which goes to its absolute or user limit and pulls the written one back when it cannot move; a write no fix makes valid is CONSTRAINT_ERROR and changes nothing (CHIP Setpoints::Fix, FixUserLimitDeadband, FixRange) | setpoints.fix | TestCHIPSetpointsLogic, TestCHIPPythonTSTAT23, TestCHIPPythonCoolingSteps, TestCHIPPythonHeatLimitsAuto, TestEdgeDeadbandPushes, TestMatterJSLimitDeadband, TestCHIPFixFailsAsAWhole, TestModelRandomWalk, devices FuzzThermostat |
| R-SRL | SetpointRaiseLower: Heat, Cool, Both move the setpoints the features have by Amount × 10, clamped to the limits, then the deadband fix; a mode without a setpoint, or an unknown one, INVALID_COMMAND | raiseLower | TestCHIPSetpointRaiseLower, TestCHIPSetpointRaiseLowerCooling, TestEdgeRaiseLowerBoundaries, TestEdgeDeadbandPushes, TestThermostatRaiseLowerDeferred, TestThermostatDeadbandOverTheWire |
| R-CSO | ControlSequenceOfOperation values allowed by the features (4.3 ControlSequenceOfOperationEnum conformance: 0-1 COOL, 2-3 HEAT, 4-5 both); default HeatingOnly, CoolingOnly or CoolingAndHeating | csoAllowed, SetControlSequenceOfOperation | TestCHIPControlSequenceOfOperation, TestCHIPControlSequenceCooling |
| R-MODE | SystemMode values of the features (Heat with HEAT, Cool with COOL, Auto with AUTO, Off always) and of the sequence (no Heat in a cooling sequence, no Cool in a heating one; Auto with any, as CHIP and matter.js: the 1.4.2 enum does not exclude it); FanOnly and Dry when configured; unknown values CONSTRAINT_ERROR | modeAllowed, SetSystemMode | TestCHIPSystemMode, TestCHIPSystemModeCooling, TestCHIPControlSequenceCooling, TestAutoAnySequence, TestThermostatModeLateAndFailing, TestThermostatCoolModeLateAndFailing |
| R-RS | ThermostatRunningState relays only of the features present (CHIP SetRunningState) | SetRunningState, Report* | TestCHIPRunningState, TestCHIPRunningStateCooling, TestEdgeRunningStateRelays |
| R-REVERT | a failed callback puts its setpoint back to the last value the device took, clamped into its limits and, with AUTO, a deadband from the other setpoint as it is; the revert sends nothing, confirms nothing and moves nothing else, so failing callbacks cannot drive each other | revertSetpoint | TestRevertPingPongBothFailing, TestRevertPingPongAfterOffline, TestRevertKeepsSuccessfulWrite, TestRevertDoesNotConfirm, TestEdgeLimitWriteFailedSetpoint, TestEdgeLimitWriteFailedCoolSetpoint, TestEdgeDeadbandFailedOutput, TestRevertRandomQueued |
| R-PERSIST | nonVolatile: both setpoints, all user limits, ControlSequenceOfOperation, SystemMode kept across restarts; LocalTemperature and RunningState not; stored values a new Config breaks are repaired at start (heating side kept) | save16, load | TestOutputsAtStart, TestEdgeRestart, TestEdgeRestartCooling, TestThermostatRestart, TestThermostatCoolRestart |
| R-REPORT | every change of a served attribute is reportable (none has Q or C in 1.4.2; Core 7.7); an unchanged write is not | commit, Notify(false) | TestCHIPLocalTemperature, TestCHIPOccupiedHeatingAndCoolingSetpoints, TestEdgeSetpointWriteBoundaries, TestThermostatModeLateAndFailing |
| R-DT | Thermostat device type rev 4: Identify, Groups (Active), Thermostat; Scenes removed in rev 4 | devices.NewThermostat | devices TestDeviceLibrary |
| R-BRIDGE | a bridged device keeps its endpoint and stored state across restarts and drives no output at start (Core 9.12); commands and writes to an unreachable one FAILURE (bridge CONFORMANCE.md) | bridge, Env.Bridged | TestThermostatRestart, TestThermostatCoolRestart, TestThermostatUnreachable, TestThermostatCoolUnreachable, TestOutputsAtStart |

## Ported tests

| Source | Cases |
|---|---|
| TestThermostatCluster.cpp | ClusterRevisionAndFeatureMap (HEAT, and HEAT+COOL+AUTO), MandatoryAttributesInAttributeList, OptionalAttributesInAttributeList (RunningState), LocalTemperatureNormalAndEvents (without events), SystemModeValidationAndEvents (HEAT and HEAT+COOL), SystemModeConstraintsWithoutFeatures (both ways), ControlSequenceOfOperation, ThermostatRunningModeAndRunningState (RunningState, with COOL), RunningStateConstraintsWithoutFeatures (both ways), MinSetpointDeadBandBackwardsCompatibilityWrite (the read; the write differs, see below). Not applicable: LocalTemperatureNotExposedFeature (LTNE), OutdoorTemperatureAttribute and LocalTemperatureCalibration (optional, not served), the ThermostatRunningMode half, DefaultDelegateImplementations (CHIP's delegate API) |
| TestThermostatSetpoints.cpp | TestSetpointsLogic, OccupiedHeatingAndCoolingSetpointsAttributes, AbsAndMinMaxLimitsAttributes and SetpointRaiseLowerCommand (heating, and HEAT+COOL+AUTO). Not applicable: the other four TestSetpointPrimitives tests (CHIP's internal classes; their limit and clamp rules are exercised through the writes), UnoccupiedSetpointsWithOccupancyFeature, SetpointRaiseLowerUnoccupied (OCC), CriticalProtection* (attributes newer than 1.4.2) |
| TC_TSTAT_2_2.py with tstat_utils.py | heating: steps 3a-3c, 6a-7c, 10a-10b, 12, 13a, 14a, 15b. COOL, HEAT+COOL and HEAT+COOL+AUTO against the model ported in `model_test.go` (status and every setpoint and limit after each write): 2a-2c, 6a-7c (AUTO), 8a-10d, 12, 13a-18a. Not applicable: 4x, 5x (OCC), 11x (MinSetpointDeadBand not writable) |
| TC_TSTAT_2_3.py | steps 2, 4a and 5a against the model; 6a, 7a need OCC |
| Test_TC_TSTAT_2_1.yaml | over the whole stack (`node/thermostat_test.go`, `node/thermostat_cool_test.go`): heating steps 2, 6a, 6b, 11b, 14b, 15a, 20, 21, 25; with COOL and AUTO steps 5a, 8, 9, 10a, 11a, 14a, 15b, 16a, 17, 18, 20, 21, 25 with the saved values. The rest is PICS-gated off |

In Docker (`contract/certtests`, `loom-dut -bridge`): TC_TSTAT_2_2 and Test_TC_TSTAT_2_1 against the
heating thermostat and the air conditioner, TC_TSTAT_2_3 against the air conditioner (its PICS:
`loom-dut-bridge-ac.tstat.pics`).

Our own edge cases (`edge_test.go`, `cool_edge_test.go`, `api_test.go`, `node/thermostat_edge_test.go`,
`node/thermostat_cool_test.go`): values at, just inside and just outside every limit for both
setpoints, for writes, RaiseLower and Reports; deadband pushes at the edges of the limits; a failed
output with a pushed setpoint (the failed one reverts through the fix, the pushed one stays);
feature gating both ways; limit ordering and the absolute bounds; access and qualities; stored
values after a restart, narrowed absolute limits, a larger deadband, unordered and corrupt stored
values; SystemMode (Cool, Dry, Auto, FanOnly) while the bridge answers late or fails, with a
subscriber; an unreachable bridged device; outputs at start, native versus bridged. A 5000-step
pseudo-random walk per feature set compares every write and RaiseLower with the model. Fuzz:
`devices.FuzzThermostat` (limits ordered, setpoints within them, the deadband, for every feature
set, after any write or command).

## Other implementations (read only)

| Implementation | What it tests that we did not | Here |
|---|---|---|
| connectedhomeip thermostat-server tests | events (newer than 1.4.2), LTNE, OutdoorTemperature, LocalTemperatureCalibration, RemoteSensing, occupancy, presets, schedules, critical protection, ThermostatRunningMode | out of scope; the rest ported |
| connectedhomeip TC_TSTAT_4_x, 5_x, TSTATM | presets, schedules, thermostat suggestions | out of scope |
| matter.js ThermostatBehaviorTest | startup reconciliation (setpoints breaking the deadband, a setpoint outside its limits, absolute limits without room for the deadband, unordered limits, narrowed absolute limits); AUTO limit deadband (coupled limit raised or lowered, pinned back, setpoint clamped and nudged, an unfixable limit write refused); SystemMode against ControlSequenceOfOperation; automatic mode management | all added (TestMatterJSStartupReconciliation, TestMatterJSLimitDeadband, TestEdgeRestart, TestConfigLimits, TestCHIPControlSequenceCooling) but automatic mode management (the thermostat choosing heat or cool itself: the device behind it does that) |
| matter.js ThermostatEventsTest | events | not in 1.4.2 |
| rs-matter tests/data_model/thermostat.rs | heating only: setpoint and limit writes, SystemMode against the sequence, ControlSequenceOfOperation write, SetpointRaiseLower, SetpointChange event and attributes | all but the event and the SetpointChange* attributes (optional, not served); it has no cooling cases |

Where they disagree:

| Case | connectedhomeip | matter.js | rs-matter | Us |
|---|---|---|---|---|
| a limit written across the other limit | the other limit follows (FixUserLimits), as the TC_TSTAT_2_2 model expects | same | CONSTRAINT_ERROR | the other limit follows (the certification test decides) |
| an AUTO limit write whose fix pulls the other user limit outside its absolute one | CONSTRAINT_ERROR (Valid checks user limits against absolute ones) | CONSTRAINT_ERROR | no AUTO | CONSTRAINT_ERROR. The TC model's `valid` (tstat_utils.py:270) does not check that and would accept it; no TC step reaches it with the default limits (TestMatterJSLimitDeadband) |
| ControlSequenceOfOperation write | SUCCESS, ignored | validated against modes | SUCCESS, ignored | values of the features stored, others CONSTRAINT_ERROR (1.4.2 has it writable; TC_TSTAT_2_2 step 12 accepts both) |
| SetpointRaiseLower with an undefined mode | INVALID_COMMAND | CONSTRAINT_ERROR (schema) | not tested | INVALID_COMMAND (ported CHIP test) |
| SystemMode EmergencyHeat, Precooling, FanOnly, Dry, Sleep | accepted with the feature (FanOnly, Dry, Sleep always) | accepted with a fitting sequence | refused (FanOnly) | FanOnly and Dry when configured, the rest refused |
| MinSetpointDeadBand write of 0..127 | SUCCESS, ignored | writable per schema | no AUTO | not writable (UNSUPPORTED_WRITE); PICS MinSetpointDeadBandWritable=0 |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| SystemMode | EmergencyHeat, Precooling, FanOnly, Dry, Sleep accepted | Off, Heat, Cool, Auto by feature; FanOnly and Dry by Config; the rest CONSTRAINT_ERROR | the devices behind it (Grenton, air conditioners) have no such modes; accepting a mode the output cannot take would only fail later |
| SystemMode against the sequence | not checked | Heat refused in a cooling sequence, Cool in a heating one; Auto allowed with any | 4.3 ControlSequenceOfOperationEnum ("Heat and Emergency are not possible"); matter.js does the same and also allows Auto |
| ControlSequenceOfOperation write | ignored, always SUCCESS (newer spec) | values of the features stored; one that rules out the current SystemMode INVALID_IN_STATE; others CONSTRAINT_ERROR | 1.4.2 has the attribute writable; a sequence must not leave SystemMode in a mode it forbids |
| MinSetpointDeadBand | writes ignored with SUCCESS | read-only, Config.DeadBand (0 is the 2.0 °C default) | write is optional in 1.4.2; a write that is ignored looks like a success to the controller |
| Revision | the revision of the newer spec at that commit | 9, from the 1.4.2 XML | the data model we serve |
| Write response | answered after the delegate's Set* | at once; a failed output reverts the value (subscribers see it) | the IM holds only invoke responses (`im.Context.Defer`); SetpointRaiseLower is deferred like the light's commands (docs/notes/app-api.md) |
| A setpoint moved by the deadband | delegate told | sent to its own output like a written one | the device has to know its new target |
| A failed callback with AUTO | n/a (the delegate decides) | the setpoint reverts within the deadband against the other one as it is, without sending or moving anything | a revert that ran the fix pushed the other setpoint, whose failing callback pushed back, endlessly (review of the cooling change) |
| Report of a setpoint | n/a | clamped to the user limits and logged; with AUTO the other setpoint moves as for a write of the reported one | the attributes must keep their constraints |
| Stored values at start | n/a (delegate) | limits pulled inside the configured absolute ones, ordered by raising the max, setpoints clamped, then the deadband repaired keeping the heating side; values that cannot be repaired give way to the Config's; not rewritten until changed | as matter.js; a Config change must not leave stored values invalid |
| Temperature writes | signed TLV | signed, or unsigned up to 32767 | lenient about a positive value sent unsigned |

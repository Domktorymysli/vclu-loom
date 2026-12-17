# behaviors/thermostat conformance

Source: Application Cluster Specification 1.4.2, 4.3 Thermostat, and the Device Library's
Thermostat device type (0x0301). The PDF text is not in the repo: conformance, access, qualities,
defaults and types below come from `data_model/1.4.2/clusters/Thermostat.xml` (cluster revision 9)
and `device_types/Thermostat.xml` (revision 4); the rules the XML leaves to the text (`<desc/>`
constraints) are cited by attribute in 4.3 as the architecture notes do (section numbers
approximate), and checked against connectedhomeip and its certification tests. Setpoint and limit
rules follow connectedhomeip `Setpoints.cpp`, `ThermostatClusterHeatingSetpoints.cpp`,
`ThermostatClusterSetpointsBase.cpp` and `ThermostatClusterWrite.cpp` at commit `3e201930`, and the
model the certification test uses (`src/python_testing/support_modules/tstat_utils.py`).

Scope: a heating-only thermostat (feature HEAT). Cooling, AUTO, occupancy, setback, presets,
schedules and atomic writes are not implemented.

## Requirements

| ID | Requirement (source) | Where | Tests |
|---|---|---|---|
| R-FEAT | at least one of HEAT, COOL (4.3 features, O.a+); SCH disallowed by the device type | FeatureMap HEAT | TestCHIPClusterRevisionAndFeatureMap |
| R-ATTR | mandatory for HEAT: LocalTemperature, OccupiedHeatingSetpoint, ControlSequenceOfOperation, SystemMode; optional [HEAT]: Abs/Min/MaxHeatSetpointLimit (served); optional ThermostatRunningState (with Config.RunningState); nothing of COOL, OCC, AUTO, SCH | `serves` | TestCHIPAttributeList, TestEdgeAccess |
| R-CMD | SetpointRaiseLower mandatory; schedule and preset commands not accepted | Info.Accepted | TestCHIPAttributeList, TestEdgeRaiseLowerBoundaries |
| R-ACCESS | OccupiedHeatingSetpoint write Operate; limits, ControlSequenceOfOperation, SystemMode write Manage; Abs limits fixed; nothing timed | generated metadata | TestEdgeAccess |
| R-UNIT | temperatures int16 in 0.01 °C, -27315..32767 (data model "temperature"); SetpointRaiseLower Amount int8 in 0.1 °C | decodeTemperature, raiseLower | TestEdgeSetpointWriteBoundaries, TestEdgeRaiseLowerBoundaries, TestEdgeLocalTemperature |
| R-LT | LocalTemperature null when no reading, else the measured value | SetLocalTemperature, Report* | TestCHIPLocalTemperature, TestEdgeLocalTemperature, TestThermostatLocalTemperatureNull, TestThermostatRestart |
| R-LIM | AbsMin ≤ MinHeat ≤ MaxHeat ≤ AbsMax; defaults 700 and 3000, user limits default to the absolute ones (4.3 AbsMin/AbsMaxHeatSetpointLimit, Min/MaxHeatSetpointLimit) | New, SetMin/MaxHeatSetpointLimit, load | TestCHIPAbsAndMinMaxLimits, TestCHIPPythonHeatLimitWrites, TestEdgeLimitOrdering, TestConfigLimits, TestEdgeRestart |
| R-SP-RANGE | OccupiedHeatingSetpoint within Min..MaxHeatSetpointLimit; a write outside is CONSTRAINT_ERROR and changes nothing; default 2000 | SetOccupiedHeatingSetpoint | TestCHIPPythonOccupiedHeatingSetpointWrites, TestEdgeSetpointWriteBoundaries, TestEdgeReportOutsideLimits |
| R-SRL | SetpointRaiseLower: Heat and Both move the heating setpoint by Amount × 10 within the limits; a mode the server has no setpoint for, or an unknown one, INVALID_COMMAND | raiseLower | TestCHIPSetpointRaiseLower, TestEdgeRaiseLowerBoundaries, TestThermostatRaiseLowerDeferred |
| R-CSO | ControlSequenceOfOperation consistent with the features: HeatingOnly or HeatingWithReheat | SetControlSequenceOfOperation | TestCHIPControlSequenceOfOperation |
| R-MODE | SystemMode values allowed by the sequence; Cool, Precooling, Auto refused without COOL/AUTO; unknown values CONSTRAINT_ERROR | SetSystemMode | TestCHIPSystemMode, TestThermostatModeLateAndFailing |
| R-RS | ThermostatRunningState without cooling relays (no COOL) | SetRunningState | TestCHIPRunningState |
| R-PERSIST | nonVolatile: OccupiedHeatingSetpoint, Min/MaxHeatSetpointLimit, ControlSequenceOfOperation, SystemMode kept across restarts; LocalTemperature and RunningState not | save16, SaveLogged | TestOutputsAtStart, TestEdgeRestart, TestThermostatRestart |
| R-REPORT | every change of a served attribute is reportable (none has Q or C in 1.4.2; Core 7.7); an unchanged write is not | Notify(false) | TestCHIPLocalTemperature, TestEdgeSetpointWriteBoundaries, TestEdgeLocalTemperature, TestThermostatModeLateAndFailing, TestThermostatLocalTemperatureNull |
| R-DT | Thermostat device type rev 4: Identify, Groups (Active), Thermostat; Scenes removed in rev 4 | devices.NewThermostat | devices TestDeviceLibrary |
| R-BRIDGE | a bridged device keeps its endpoint and stored state across restarts and drives no output at start (Core 9.12); commands and writes to an unreachable one FAILURE (bridge CONFORMANCE.md) | bridge, Env.Bridged | TestThermostatRestart, TestThermostatUnreachable, TestOutputsAtStart |

## Ported tests

| Source | Cases |
|---|---|
| TestThermostatCluster.cpp | ClusterRevisionAndFeatureMap, MandatoryAttributesInAttributeList, OptionalAttributesInAttributeList (RunningState), LocalTemperatureNormalAndEvents (without events), SystemModeValidationAndEvents (heating modes), SystemModeConstraintsWithoutFeatures, ControlSequenceOfOperation, ThermostatRunningModeAndRunningState (RunningState), RunningStateConstraintsWithoutFeatures. Not applicable: LocalTemperatureNotExposedFeature (LTNE), OutdoorTemperatureAttribute and LocalTemperatureCalibration (optional, not served), MinSetpointDeadBandBackwardsCompatibilityWrite (AUTO), DefaultDelegateImplementations (CHIP's delegate API) |
| TestThermostatSetpoints.cpp | OccupiedHeatingAndCoolingSetpointsAttributes, AbsAndMinMaxLimitsAttributes and SetpointRaiseLowerCommand (heating halves). Not applicable: the five TestSetpointPrimitives tests (CHIP's internal classes; their limit and clamp rules are exercised through the writes), UnoccupiedSetpointsWithOccupancyFeature, SetpointRaiseLowerUnoccupied (OCC), CriticalProtection* (attributes newer than 1.4.2) |
| TC_TSTAT_2_2.py with tstat_utils.py | steps 3a-3c, 6a-7c, 10a-10b, 12, 13a, 14a and 15b. Not applicable: the COOL, OCC and AUTO steps |
| Test_TC_TSTAT_2_1.yaml | over the whole stack (`node/thermostat_test.go`): steps 2, 6a, 6b, 11b, 14b, 15a, 20, 21, 25 with the saved MaxHeatSetpointLimit. The other steps are PICS-gated off for this thermostat |

Our own edge cases (`edge_test.go`, `api_test.go`, `node/thermostat_edge_test.go`): values at, just
inside and just outside every limit for writes, RaiseLower and Reports; limit ordering and the
absolute bounds; access and qualities; stored values after a restart, narrowed absolute limits,
unordered and corrupt stored values; LocalTemperature null versus a value over the wire; SystemMode
written twice before a late callback (the device gets the latest) and a failing callback (the
revert reaches a subscriber); an unreachable bridged device; outputs at start, native versus
bridged. Fuzz: `devices.FuzzThermostat` (limits ordered, setpoint within them, after any write or
command).

## Other implementations (read only)

| Implementation | What it tests that we did not | Here |
|---|---|---|
| connectedhomeip thermostat-server tests | events (SystemModeChange, SetpointChange, LocalTemperatureChange, RunningStateChange: newer than 1.4.2), LTNE, OutdoorTemperature, LocalTemperatureCalibration, RemoteSensing, MinSetpointDeadBand, cooling, occupancy, presets, schedules, critical protection | out of scope (not in 1.4.2 or not HEAT-only); the rest ported |
| connectedhomeip TC_TSTAT_2_3, 4_x, 5_x, TSTATM | AUTO deadband, presets, schedules, thermostat suggestions | out of scope |
| matter.js ThermostatBehaviorTest | startup reconciliation of stored or configured limits (narrowed absolute limits, unordered user limits raise the max); unordered absolute limits refuse to start; SystemMode against ControlSequenceOfOperation; deadband repairs; automatic mode management | startup repairs added (TestEdgeRestart), unordered absolute limits (TestConfigLimits), mode against sequence (only Off/Heat with heating sequences); deadband and automatic mode out of scope |
| matter.js ThermostatEventsTest | events | not in 1.4.2 |
| rs-matter tests/data_model/thermostat.rs | over the wire: setpoint write in and out of range, limit writes dragging the setpoint, SystemMode limited by the sequence, ControlSequenceOfOperation write, SetpointRaiseLower clamping and Cool INVALID_COMMAND, SetpointChange event and SetpointChangeSource attributes | all but the event and the SetpointChange* attributes (optional, not served) |

Where they disagree:

| Case | connectedhomeip | matter.js | rs-matter | Us |
|---|---|---|---|---|
| a limit written across the other limit | the other limit follows (FixUserLimits), as the TC_TSTAT_2_2 model expects | same | CONSTRAINT_ERROR | the other limit follows (the certification test decides) |
| ControlSequenceOfOperation write | SUCCESS, ignored | validated against modes | SUCCESS, ignored | heating sequences stored, others CONSTRAINT_ERROR (1.4.2 has it writable; TC_TSTAT_2_2 step 12 accepts both) |
| SetpointRaiseLower with an undefined mode | INVALID_COMMAND | CONSTRAINT_ERROR (schema) | not tested | INVALID_COMMAND (ported CHIP test) |
| SystemMode EmergencyHeat, FanOnly, Dry, Sleep with HEAT | accepted | accepted with a heating sequence | refused (FanOnly) | refused |

## Deliberate choices

| Where | CHIP | Us | Why |
|---|---|---|---|
| SystemMode | EmergencyHeat, FanOnly, Dry, Sleep accepted with HEAT | only Off and Heat; the rest CONSTRAINT_ERROR | the devices behind it (Grenton) have no such modes; accepting a mode the output cannot take would only fail later |
| ControlSequenceOfOperation write | ignored, always SUCCESS (newer spec) | HeatingOnly and HeatingWithReheat stored; cooling sequences and values over 5 CONSTRAINT_ERROR | 1.4.2 has the attribute writable; TC_TSTAT_2_2 step 12 accepts both |
| Revision | the revision of the newer spec at that commit | 9, from the 1.4.2 XML | the data model we serve |
| Write response | answered after the delegate's Set* | at once; a failed output reverts the value (subscribers see it) | the IM holds only invoke responses (`im.Context.Defer`); SetpointRaiseLower is deferred like the light's commands (docs/notes/app-api.md) |
| Report of a setpoint | n/a | clamped to the user limits and logged | the attribute must stay within its limits |
| Stored values at start | n/a (delegate) | limits pulled inside the configured absolute ones, ordered by raising the max; the setpoint clamped; not rewritten until changed | as matter.js; a Config change must not leave stored values outside the limits |
| Temperature writes | signed TLV | signed, or unsigned up to 32767 | lenient about a positive value sent unsigned |

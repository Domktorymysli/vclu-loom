# behaviors/colorcontrol conformance

Source: Application Cluster Specification, 3.2 Color Control (the PDF text is not in the repo;
section numbers are those of matter.js's spec-generated model, `color-control.resource.ts`, and
of connectedhomeip's comments where the model has none). Data model:
`data_model/1.4.2/clusters/ColorControl.xml` (cluster revision 7) and
`device_types/ExtendedColorLight.xml` (0x010D revision 4). Behaviour follows connectedhomeip
`src/app/clusters/color-control-server/ColorControlCluster.cpp` at commit `3e201930`.

Features: HueSaturation (HS), XY, ColorTemperature (CT). Extended Color Light makes XY and CT
mandatory, HS optional; EnhancedHue and ColorLoop are optional and not implemented.

## Requirements

| Requirement | Section | Status | Tests |
|---|---|---|---|
| FeatureMap and ColorCapabilities equal, HS/XY/CT bits | 3.2.4, 3.2.7.19 | done | TestFeatureMapAndColorCapabilities |
| Attribute list per feature: HS CurrentHue/CurrentSaturation; XY CurrentX/CurrentY; CT ColorTemperatureMireds, ColorTempPhysicalMin/MaxMireds, CoupleColorTempToLevelMinMireds, StartUpColorTemperatureMireds; always ColorMode, Options, NumberOfPrimaries, EnhancedColorMode, ColorCapabilities; RemainingTime (mandatory for the device type) | 3.2.7, device type | done | TestAttributesListIsFeatureGated, TestFeatureComposition, devices TestDeviceLibrary |
| Accepted commands per feature; StopMoveStep with any of HS/XY/CT; no EnhancedHue/ColorLoop commands | 3.2.8 | done | TestFeatureComposition |
| CurrentHue 0..254, CurrentSaturation 0..254 | 3.2.7.2, 3.2.7.3 | done; legacy hue saturates at 254 across 0xFF00..0xFFFF of the 16-bit position | TestLegacyHueRateMoveSweepsThroughConstraintMax, FuzzColorLight |
| CurrentX, CurrentY 0..0xFEFF | 3.2.7.5, 3.2.7.6 | done | TestMoveToColorBoundaries, TestMoveColorRate |
| ColorTemperatureMireds within the physical range, commands clamp to it | 3.2.7.9, 3.2.7.20, 3.2.7.21 | done | TestMoveToColorTemperatureClampsToPhysicalRange, TestColorCC6 |
| CoupleColorTempToLevelMinMireds within the physical range | 3.2.7.22 | done (clamped) | TestCoupleMinMiredsInPhysicalRange |
| ColorMode and EnhancedColorMode follow the last command's mode, reported on change | 3.2.7.10, 3.2.7.13 | done | TestModeSwitchStartsFromConvertedColor, TestColorCC31 |
| Attributes of another mode: the current color converted | 3.2.8.2 | done (sRGB/D65 math, Planckian locus, McCamy) | TestReadConvertsOtherModes, convert_test.go |
| Options: ExecuteIfOff gate with mask/override; reserved bits kept | 3.2.7.11, 3.2.8.3 | done | TestCommandHandlerIsGatedWhileOff, TestExecuteIfOffOptions, TestColorCC51 |
| Argument errors before the ExecuteIfOff gate | 3.2.8 | done | TestInvalidArgumentsRejectedWhileOff |
| MoveToHue directions, half circle goes up | 3.2.8.4 | done | TestMoveToHue*, TestColorCC31 |
| MoveHue: rate per second, endless, Stop stops hue and saturation, rate 0 INVALID_COMMAND | 3.2.8.5 | done | TestMoveHueRate*, TestMoveStopHaltsBothAxes, TestColorCC32 |
| StepHue wraps; step 0 INVALID_COMMAND | 3.2.8.6 | done | TestStepHue*, TestColorCC33 |
| MoveToSaturation, MoveSaturation (to 0/254), StepSaturation (clamped) | 3.2.8.7-3.2.8.9 | done | TestMoveToSaturation, TestMoveSaturation, TestStepSaturation, TestColorCC4 |
| Hue and saturation move independently | 3.2.5.2 (CHIP) | done | TestMoveStopHaltsBothAxes, TestHueMovesWhileSaturationCommandsArrive |
| MoveToHueAndSaturation, shortest way | 3.2.8.10 | done | TestMoveToHueAndSaturation, TestColorCC4 |
| MoveToColor, MoveColor (to the xy edge, both 0 stop), StepColor (both 0 INVALID_COMMAND) | 3.2.8.11-3.2.8.13 | done | TestMoveToColor, TestMoveColorRate, TestStepColor, TestColorCC5 |
| MoveToColorTemperature; MoveColorTemperature and StepColorTemperature with min/max fields (0: physical limit, otherwise clamped into the physical range, crossed: CONSTRAINT_ERROR); a move or step never goes against its direction | 3.2.8.14, 3.2.8.21, 3.2.8.22 | done | TestColorTemperature*, TestCTFieldsOutsidePhysicalRange, TestColorCC6 |
| StopMoveStep stops every movement | 3.2.8.20 | done | TestStopMoveStepFreezesTransition, TestColorCC81 |
| TransitionTime at most 0xFFFE | 3.2.8.4.3 and the other commands | done | TestColorTemperatureCommandBoundaries, TestLegacyHueCommandsRejectHueAboveMax |
| RemainingTime: set by a command, reported at 0, from 0 past 10, or a command change over 10; saturates at 0xFFFE (0xFFFF for an endless hue move, CHIP) | 3.2.7.4 | done | TestRemainingTimeCommandReportsOnlyOnLargeDelta, TestFreshCommandSetsRemainingTime, TestStopResetsRemainingTime, TestSlowRateMoveSaturatesRemainingTime, node TestColorReportsQuietly |
| Quieter reporting (Q) of CurrentHue, CurrentSaturation, CurrentX, CurrentY, ColorTemperatureMireds: steps quiet, reported at the end of a movement (also when stopped or replaced) | 3.2.7.2-3.2.7.9 | done | TestTransitionReporting, TestCommandDuringTransition, TestStopMidTransition, node TestColorReportsQuietly |
| StartUpColorTemperatureMireds: writable (Manage), 1..0xFEFF or null; applied at start within the physical range, forcing CT mode; stored so a later null start keeps it | 3.2.7.23 | done; not applied on a bridged Env | TestStartUpColorTemperature*, TestStartupAppliesStartUpColorTemperature, TestBridgedStart |
| CoupleColorTempToLevel: a CurrentLevel change moves the color temperature in CT mode (254 is CoupleColorTempToLevelMinMireds, 1 the physical maximum) | 3.2.7.22, Level Control 1.6.6.9 | done | TestCoupleColorTempToLevel*, node TestColorCoupledToLevel, levelcontrol TestCoupledLevel |
| NumberOfPrimaries | 3.2.7.24 | null (primaries not described, as CHIP without StaticConfig) | TestFeatureComposition |
| Primaries, white point, color points, DriftCompensation, CompensationText | 3.2.7.7, 3.2.7.8, 3.2.7.25-3.2.7.33 | not implemented (optional) | |
| Non-volatile: EnhancedColorMode and the active mode's values; stored when a movement settles, not per step | 3.2.7 (N quality) | done | TestColorSurvivesReboot, TestStopFreezesAndPersistsCurrentValue, TestIdleStopDoesNotWriteNvm, TestTransitionStepsNotStored, node TestColorRestart |
| Scene fields: the feature's attributes plus EnhancedColorMode; an added set must carry its mode's attributes; recall over the transition time, pairs of attributes the endpoint lacks ignored | 3.2.7 (S quality), 3.2.7.1.1 (CHIP) | done | the TestColorControlScenes ports, TestSceneRoundTrip, TestSceneStopsHueMove |
| Extended Color Light: Identify (TriggerEffect), Groups, Scenes Management, On/Off Lighting, Level Control OnOff+Lighting (1..254), Color Control XY+CT, RemainingTime | Device Library, Extended Color Light | done | devices TestDeviceLibrary |

## Ported tests

| CHIP file | Ported | Not ported |
|---|---|---|
| TestColorControlCluster.cpp | 8 of 8 (the four Interpolate cases in one test) | |
| TestColorControlAttributes.cpp | 5 of 5 | |
| TestColorControlCommands.cpp | 32 of 49 (MoveToHueHalfCircleTieGoesUp and the immediate MoveToHueAndSaturation with legacy hues; the legacy halves of LegacyHueCommandsRejectHueAboveMax and HueCommandsRejectOutOfRangeTransitionTime) | 17 EnhancedHue or ColorLoop cases |
| TestColorControlCoupling.cpp | 5 of 5 | |
| TestColorControlPersistence.cpp | 10 of 12 | ColorLoopResumesAfterReboot, DormantColorLoopDoesNotResumeUnderStartupCt (ColorLoop) |
| TestColorControlScenes.cpp | 13 of 17 | SupportsClusterMatchesOwnEndpointOnly (our scenes server dispatches per endpoint), ApplySceneStartsColorLoopWhenSupported, ApplySceneColorLoopReplacesXYTransition, SerializeSaveWritesCurrentHueInLegacyMode (EnhancedHue) |

Over the whole stack (`node/color_test.go`, a bridged light, fake clock): the steps of
Test_TC_CC_3_1, 3_2, 3_3, 4_1, 4_2, 4_3, 4_4, 5_1 (with ExecuteIfOff while off), 5_2, 5_3,
6_1, 6_2, 6_3 and 8_1 without operator steps, the reporting counts of TC_CC_2_2, and the
restart of TC_CC_6_5 (stored color and mode kept; StartUpColorTemperatureMireds is not applied
on a bridged light).

## Deliberate differences from CHIP

| Where | CHIP | Us | Why |
|---|---|---|---|
| TransitionTime 0 | applied at the first 100 ms tick | applied in the command | the command is answered after the output took the value (docs/notes/app-api.md) |
| Output | delegate On*Changed per tick, conversions by the delegate | one `Output(Color)` per step through the Driver (latest value wins); conversions in the server (`convert.go`) | architecture decision 1; vclu's RGBW modules need RGB anyway |
| Command response | SUCCESS when accepted | after the output took the value set at once; a failure answers FAILURE and the last color the output took returns, also across modes | decisions of 14.12.2026 |
| Stop, or a command replacing a movement | values frozen quietly | the quietly changed values are reported | quieter reporting reports the end of a movement; matter.js does the same |
| First start without storage | first feature of HS, XY, CT, seeded from the configured color only if it is of that mode | `Config.Initial` when its mode is supported | the application knows the light's last color |
| Bridged Env | (no bridge concept) | no output at creation, StartUpColorTemperatureMireds not applied | as the other bridged servers |
| CT move/step fields outside the physical range | each field clamped on one side only: Step Down from 300 with a minimum of 600 ends at 600, Move Up with a maximum of 100 at 100 | both bounds clamped into the physical range, and the target never against the direction (the color stays) | ColorTemperatureMireds must stay in the physical range (3.2.7.9); a Down step that raises the temperature contradicts 3.2.8.22 |
| Output on a mode switch | the delegate converts; nothing is written when the value stays | the color in the new mode reaches `Output` | the device has to know the mode changed |
| A scene in a mode the light lacks | CHIP_ERROR_INVALID_ARGUMENT (FAILURE) | FAILURE | as CHIP; matter.js ignores the scene |
| AddScene with a bad pair | CHIP_ERROR_INVALID_ARGUMENT (FAILURE) | CONSTRAINT_ERROR out of range, INVALID_COMMAND wrong type or missing mode attributes, UNSUPPORTED_ATTRIBUTE unknown ID | the convention of behaviors/onoff and levelcontrol (endpoint.SceneU8) |

## Compared with matter.js

`packages/node/test/behaviors/color-control` (ColorControlServerTest, ColorControlScenesTest,
RemainingTimeTest, ColorConversionUtilsTest), read for comparison only. Cases in scope added
here: hue moving while saturation commands arrive faster than a tick (found a bug: each command
postponed the tick), an XY axis without rate or step holds, cropped targets taking the whole
transition time, Stops of other axes leaving a movement alone, a Stop while idle reporting
nothing, values of a replaced movement reported, a scene recall stopping a hue move, the
conversions round trip. One deliberate difference: a CT step Up from above the command maximum
stays where it is (matter.js moves it down to the maximum; here a step never goes against its
direction). Not applicable: the stop hooks and hardware feedback (matter.js API),
EnhancedHue and ColorLoop, primaries. rs-matter has no Color Control cluster.

## Echo of the output

A `Report` is an echo, and changes nothing, when it is the current color (exactly, or within 2
per RGB channel when it comes in another mode) or a color handed to `Output` that has not
returned yet (within 2 per RGB channel). Once the output is idle, any other color is real, an
earlier color too (TestReportBackToEarlierColor, TestReportSmallChange, node
TestColorReportWhileSetColorBlocked).

## Reporting

CHIP marks every step quiet and the arriving tick reportable; so does this server. TC_CC_2_2
allows at most 12 reports of a color attribute in 20 s; a 10 s transition reports once.

# behaviors/measurement conformance

Source: Application Cluster Specification 1.6.1, 2.3 Temperature Measurement (revision 4), 2.2
Illuminance Measurement (revision 3) and 2.6 Relative Humidity Measurement (revision 3, data_model
1.4.2 WaterContentMeasurement.xml); behaviour follows connectedhomeip `TemperatureMeasurementCluster.cpp`,
`IlluminanceMeasurementCluster.cpp` and `RelativeHumidityMeasurementCluster.cpp` (commit `3e201930`).
The spec PDF is not in the repo: section numbers follow the 1.4 layout of the cluster chapters, and the
rules come from the data_model 1.4.2 XML, CHIP and the spec text matter.js generates its model from.

Ported tests, all passing: TestTemperatureMeasurementCluster.cpp 4 of 4 (AttributeTest,
ReadAttributeTest, MeasuredValue, MeasuredValueRange), TestRelativeHumidityMeasurementCluster.cpp 7 of 7
(AttributeListTest, ReadAttributeTest, MeasuredValue, ConfigValues, MeasuredValueWithPartialRange,
ToleranceBoundary, MeasuredValueRespectsConfiguredRange), both in `chip_test.go`, and
TestIlluminanceMeasurementCluster.cpp 4 of 4 (AttributeTest, ReadAttributeTest, MeasuredValue with the
difference below, MeasuredValueRange) in `illuminance_test.go`.

| Deliberate choice | CHIP | Us |
|---|---|---|
| Invalid configuration | VerifyOrDie | `New*` returns an error |
| MaxMeasuredValue alone | any value | at least the lowest MinMeasuredValue + 1 (spec constraint) |
| Report from the application | `SetMeasuredValue` returns the error | `Report` posts to the loop; an out-of-range value is logged and dropped |
| Illuminance 65535 (MeasuredValue, MaxMeasuredValue) | accepted when no maximum is set (TestIlluminanceMeasurementCluster.cpp:187, :197) | CONSTRAINT_ERROR: the range ends at 0xFFFE (2.2.5.1) and a nullable uint16 loses its top value to null (Core 7.18) |

## Illuminance Measurement requirements

| Requirement | Section | Status | Test |
|---|---|---|---|
| Cluster 0x0400, revision 3, no features | 2.2.1, 2.2.4 | done | TestCHIPIlluminanceReadAttributes |
| MeasuredValue, MinMeasuredValue, MaxMeasuredValue mandatory, nullable, null at start | 2.2.5 | done | TestCHIPIlluminanceAttributeList, TestCHIPIlluminanceReadAttributes |
| MeasuredValue = 10000 × log10(lux) + 1 for 1 lx..3.576 Mlx, giving 1..0xFFFE | 2.2.5.1 | `LuxValue`, `Lux`, `ReportLux` (rounded to the nearest unit) | TestLuxValue |
| MeasuredValue 0: too low to measure, valid whatever the range | 2.2.5.1 | done; ReportLux gives 0 below 1 lx and below MinMeasuredValue | TestCHIPIlluminanceMeasuredValue, TestIlluminanceReports, TestILL22 |
| MeasuredValue within Min..Max otherwise; null is unknown | 2.2.5.1 | CONSTRAINT_ERROR from `SetMeasuredValue`, `Report` drops it | TestCHIPIlluminanceMeasuredValue, TestIlluminanceReports |
| MinMeasuredValue 1..0xFFFD | 2.2.5.2 | done | TestCHIPIlluminanceMeasuredValueRange |
| MaxMeasuredValue MinMeasuredValue + 1..0xFFFE | 2.2.5.3 | done (CHIP and matter.js check only the lower bound) | TestIlluminanceMaxBound |
| Tolerance optional, at most 2048 | 2.2.5.4 | done | TestIlluminanceConfigErrors |
| LightSensorType optional, nullable enum (photodiode, CMOS) | 2.2.5.5 | done; values above CMOS refused at configuration | TestIlluminanceConfigErrors, TestILL21 |
| MeasuredValue reportable; every change reported, none without one | 2.2.5.1, Core 7.7 | done | TestIlluminanceReports, TestILL22 |
| Light Sensor device 0x0106 rev 3: Identify, Illuminance Measurement (Groups only as a client) | Device Library 7.2 | done | devices TestDeviceLibrary, TestLightSensorRange |

Cert tests: Test_TC_ILL_2_1 and the operator-free steps of Test_TC_ILL_2_2 run over the stack
(node `TestILL21`, `TestILL22`); connectedhomeip has no python ILL tests at the pinned commit.

## Compared with other implementations (read only)

| Case | CHIP | matter.js | rs-matter | Us |
|---|---|---|---|---|
| Unit tests | 4 (ported) | none for the cluster; the model's constraints validate state | no Illuminance cluster | ported + own |
| 0 always valid | yes | yes (constraint "0, min to max") | — | yes |
| Max upper bound 0xFFFE | not checked | not checked | — | checked |
| Min/Max at run time | `SetMeasuredValueRange` | Fixed quality in its newer model (revision 5) | — | `SetRange` (1.4.2 XML: not fixed) |
| Lux conversion | none (raw values) | none | — | `LuxValue`, `ReportLux` |

# behaviors/measurement conformance

Source: Application Cluster Specification 1.6.1, 2.3 Temperature Measurement (revision 4) and 2.6
Relative Humidity Measurement (revision 3, data_model 1.4.2 WaterContentMeasurement.xml); behaviour
follows connectedhomeip `TemperatureMeasurementCluster.cpp` and `RelativeHumidityMeasurementCluster.cpp`
(commit `3e201930`).

Ported tests (`chip_test.go`), all passing: TestTemperatureMeasurementCluster.cpp 4 of 4
(AttributeTest, ReadAttributeTest, MeasuredValue, MeasuredValueRange) and
TestRelativeHumidityMeasurementCluster.cpp 7 of 7 (AttributeListTest, ReadAttributeTest, MeasuredValue,
ConfigValues, MeasuredValueWithPartialRange, ToleranceBoundary, MeasuredValueRespectsConfiguredRange).

| Deliberate choice | CHIP | Us |
|---|---|---|
| Invalid configuration | VerifyOrDie | `New*` returns an error |
| MaxMeasuredValue alone | any value | at least the lowest MinMeasuredValue + 1 (spec constraint) |
| Report from the application | `SetMeasuredValue` returns the error | `Report` posts to the loop; an out-of-range value is logged and dropped |

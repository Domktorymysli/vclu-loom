# behaviors/occupancy conformance

Source: Application Cluster Specification 1.6.1, 2.7 Occupancy Sensing (data_model 1.4.2, revision 5);
behaviour follows connectedhomeip `OccupancySensingCluster.cpp` (commit `3e201930`).

Ported tests (`chip_test.go`) from TestOccupancySensingCluster.cpp (24 cases), all passing:
TestReadClusterRevision, TestReadFeatureMap, TestAttributeListMandatoryOnly,
TestOccupancySensorTypeAttributesFromFeatures (all 8 rows of the spec table), TestSetOccupancy,
TestOccupancyChangedEvent. Not applicable: the HoldTime cases (15; HoldTime is optional and not
served), TestFeatureMapHasOccupancyEvent and TestOccupancyChangedEventAlwaysGenerated (the OccupancyEvent
feature is newer than 1.4.2; we always log the event, through `endpoint.Env.Events`), TestDeprecatedAttributesVisibility.

| Deliberate choice | CHIP | Us |
|---|---|---|
| No feature given | empty FeatureMap | PIR (1.4.2: at least one feature, O.a+) |

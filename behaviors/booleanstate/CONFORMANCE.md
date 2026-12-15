# behaviors/booleanstate conformance

Source: Application Cluster Specification 1.6.1, 1.7 Boolean State (data_model 1.4.2: revision 1, no
features, StateChange optional); behaviour follows connectedhomeip `BooleanStateCluster.cpp` (commit `3e201930`).

Ported tests (`chip_test.go`): TestBooleanStateCluster.cpp 5 of 5, all passing.

| Deliberate choice | CHIP | Us |
|---|---|---|
| FeatureMap | ChangeEvent (newer revision) | 0: 1.4.2 has no feature; StateChange is always logged (`endpoint.Env.Events`) |

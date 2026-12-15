# behaviors/switchcluster conformance

Source: Application Cluster Specification 1.6.1, 1.13 Switch (data_model 1.4.2, revision 2); the event
methods follow connectedhomeip `SwitchCluster.cpp`, `Click` and `LongPress` the sequences of
`examples/all-clusters-app/linux/ButtonEventsSimulator.cpp` (commit `3e201930`).

Ported tests (`chip_test.go`): TestSwitchCluster.cpp 4 of 4 (AttributeTest, ReadAttributeTest,
CurrentPosition, Events), all passing; plus the event sequences TC_SWTCH.py 2.5 (MS, MSR, MSL, MSM)
and 2.6 (Action Switch) expect, in memory.

| Deliberate choice | CHIP | Us |
|---|---|---|
| Invalid configuration | VerifyOrDie | `New` returns an error |
| A position out of range | CHIP_ERROR_INVALID_ARGUMENT | CONSTRAINT_ERROR |
| Press past MultiPressMax | simulator: count reported for a non-Action Switch | MultiPressComplete with 0 and no MultiPressOngoing past the maximum, for both |
| CurrentPosition | volatile | volatile (the XML marks it nonVolatile; a button is released at start) |

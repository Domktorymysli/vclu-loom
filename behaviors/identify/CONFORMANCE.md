# behaviors/identify conformance

Source: Application Cluster Specification 1.6.1, 1.2 Identify; behaviour follows connectedhomeip
`IdentifyCluster.cpp` (commit `3e201930`).

Ported tests (`chip_test.go`): TestIdentifyCluster.cpp, 20 of 21 cases (TestCreate is construction
only), all passing. Over the stack: Test_TC_I_2_2.yaml steps without user prompts (`node/light_test.go`).

| Deliberate choice | CHIP | Us |
|---|---|---|
| Write to IdentifyType at the cluster | UNSUPPORTED_ATTRIBUTE | UNSUPPORTED_WRITE (the IM answers first anyway) |
| Delegate | OnIdentifyStart/Stop, OnTriggerEffect | `Config.Output(bool)`, `Config.Effect` outside the loop |

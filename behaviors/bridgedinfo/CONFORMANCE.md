# behaviors/bridgedinfo conformance

Source: Matter Core Specification 1.6.1, 9.13 Bridged Device Basic Information (cluster revision
from data_model 1.4.2: 5); behaviour follows connectedhomeip `BridgedDeviceBasicInformationCluster.cpp`
(commit `3e201930`).

Ported tests (`chip_test.go`) from TestBridgedDeviceBasicInformationCluster.cpp (29 cases): 15 ported
or partly ported, all passing: TestEmptyAttributes, TestPartialAttributes, TestAllAttributes (the
attributes we serve), TestAttributeReads, TestReachableChangedEvent, TestReachableChangedSuppression,
TestFeatureMap and TestAcceptedCommands (without ICD), TestSetNodeLabel, TestSetNodeLabelEmpty,
TestWriteNodeLabel, TestWriteConfigurationVersion, TestNodeLabelPersistence, TestStartupPersistence.
Not applicable: KeepActive and ICD (7 cases, BIS feature not supported), ConfigurationVersion (3),
DeviceLocation (5, newer than 1.4.2), the delegate error and the BasicInformation proxy (2).
Over the stack: `node/bridge_test.go`, `bridge/bridge_test.go`.

| Deliberate choice | CHIP | Us |
|---|---|---|
| Attributes | every fixed field it is given | UniqueID, NodeLabel, Reachable; VendorName, ProductName, SerialNumber when set. No ProductID (9.13.5.1: SHALL NOT for non-Matter devices), no VendorID (only Alliance-assigned IDs) |
| NodeLabel delegate | told about every change, also the stored label at Startup | `OnNodeLabel` told about controller writes only; the application reads `NodeLabel()` |
| ConfigurationVersion | optional | not served (provisional in 1.4.2); the bridge increases Basic Information's |

# endpoint conformance

The Descriptor cluster of application endpoints (spec 9.5): DeviceTypeList, ServerList (cluster ID
order), ClientList (empty), PartsList (empty: leaf endpoints). CHIP's TestDescriptorCluster.cpp has
AttributesTest (mandatory attributes only, matched) and OnEndpointChangedTest (PartsList reporting on
dynamic endpoints: not applicable, no dynamic endpoints yet). Tested over the stack in
`node/light_test.go` TestLightDescriptor (Test_TC_DESC_2_1.yaml steps 1a/1b, manual in the plan).

Data versions start random and grow with every change (7.10.3), quiet changes included. `Env.Events` is
the node's event log; `Base.LogEvent` records a server's events there (INFO, no fabric).

Own tests (`endpoint_test.go`): driver order across outputs whatever order workers run in, coalescing
(latest value moved to the end), a driver shared by endpoints, `Run` never posting on the caller and
refusing without a loop or after `Close`, nothing firing after `Close`, persistence (unchanged values
skipped, `SaveLater` once per `SaveDelay`, `Flush`), Descriptor ServerList order, outlet results:
a stale failure does not revert a newer value, nothing to revert to before a confirmed value
(TestOutletRevertOrdering), `Command` without a deferrable request, no goroutine left. The whole path
(deferred response, ack, revert seen by a subscriber, timeout, coalescing) is `node/defer_light_test.go`.

Without a loop (`Env.Post` nil) callbacks and their results stay on the caller's goroutine and
commands are answered at once, so no deferred response completes off the loop (TestNoLoopStaysOnCaller).

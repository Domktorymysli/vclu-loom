# clock conformance

The specification defines no clock behaviour to test against, and connectedhomeip's
`System::Clock` mock (`src/system/SystemClock.h`, `ClockImpl` test double) has no unit tests of
its own to port. `clock_test.go` checks the fake clock's contract that the other packages rely on:
callbacks run in deadline order (ties in scheduling order) with `Now()` set to their deadline,
callbacks scheduled from a callback run within the same `Advance`, `Stop` reports pending once, and
time never moves backwards.

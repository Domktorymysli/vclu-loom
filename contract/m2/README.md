# M2a interop with chip-tool: subscriptions and events (manual)

    contract/m2/run.sh

Same container as `contract/m1` (chip-cert-bins image pinned by `contract/cert/run.sh`, host
networking, our mDNS responder). After `chip-tool pairing onnetwork-long`:

1. `chip-tool basicinformation read-event start-up 0x12344321 0`: must print the StartUp event with
   `SoftwareVersion: 1`.
2. `chip-tool interactive start` runs `basicinformation subscribe node-label 1 10 0x12344321 0` for
   22 s.
3. 5 s in, a second chip-tool process (its own copy of the controller storage,
   `--storage-directory`) runs `basicinformation write node-label kitchen 0x12344321 0`.

Passes when the interactive chip-tool prints `Subscription established`, then `NodeLabel: kitchen`
from a report, and refreshes its liveness timer at least three times (priming, the change, the
empty report at the max interval). Logs: `out/m2/`. The container is removed on exit.

## Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64): PASS

    [TOO] Endpoint: 0 Cluster: 0x0000_0028 Event 0x0000_0000
    [TOO]   Event number: 0
    [TOO]   Priority: Critical
    [TOO]   StartUp: {
    [TOO]     SoftwareVersion: 1
    [TOO]   NodeLabel:
    [DMG] Subscription established in 3ms with SubscriptionID = 0x1ae1a1fc MinInterval = 1s MaxInterval = 10s Peer = 01:0000000012344321
    [TOO]   NodeLabel: kitchen
    == liveness refreshes: 3 (priming, the change, then every max interval)

The NodeLabel report came right after the second process's write (the server checks data versions
after every request; the min interval of 1 s had passed). chip-tool armed its liveness timer for 23 s
(max interval plus its own margin) on each report.

Not shown by this run: the ShutDown event (chip-tool had quit before the DUT stopped), event
subscriptions and urgent events against CHIP (in memory only: `im` TestCHIPSubscribeUrgentEvents,
`node` TestSpecNodeEventsAndSubscriptions), subscriptions from Apple Home or Google.

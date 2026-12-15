# M2 light interop with chip-tool (manual)

    contract/m2-light/run.sh

Builds `cmd/loom-dut` for linux/arm64 and runs it with `-light` (a Dimmable Light on endpoint 1,
`devices.NewDimmableLight`), avahi and `chip-tool` from the `chip-cert-bins` image that
`contract/cert/run.sh` pins, in one host-networked container (see `contract/m1/README.md` for why).
chip-tool commissions node 0x12344321 (`pairing onnetwork-long`), reads endpoint 0's PartsList and
endpoint 1's DeviceTypeList, runs `onoff toggle` and `levelcontrol move-to-level 128 10 0 0` on
endpoint 1, reads OnOff and CurrentLevel, then the DUT is stopped and started again over the same
state directory and both are read again. Passes on 7 checks: commissioning, two SUCCESS statuses,
OnOff TRUE and CurrentLevel 128 before and after the restart. Logs: `out/m2-light/`.

Needs Docker and the image (arm64 only). Not in CI.

## Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64): PASS (7/7)

chip-tool commissioned the DUT ("Device commissioning completed with success"), read PartsList `[1]`
and DeviceTypeList `{DeviceType: 257 (Dimmable Light), Revision: 3}`; `onoff toggle` and
`move-to-level 128 10 0 0` answered `Status=0x0`; reads gave `OnOff: TRUE`, `CurrentLevel: 128`. The
DUT log shows the 1 s transition from 254 to 128 in ~12 ms steps through the output. After the
restart the DUT started with `light: on=true`, `light: level=128` and chip-tool read the same values
over new CASE sessions.

Not shown by this run: subscriptions (Apple Home subscribes; the report engine is separate work),
commands answered after the hardware confirms (see `docs/notes/app-api.md`).

Rerun after the review fixes (ordered driver, bounded writes, loop-only Report), same day: PASS (7/7),
same values; the 1 s fade reached the output as 118 coalesced level calls.

## Subscriptions (after the restart), 14.12.2026: PASS (10/10) on two runs out of three

An interactive chip-tool subscribes `onoff subscribe on-off 0 30` and `levelcontrol subscribe
current-level 0 30 --keepSubscriptions true` on endpoint 1; a second chip-tool (own storage copy)
sends `onoff toggle`, then `kill -USR1` makes loom-dut report the light toggled at the wall (an
application `Report`, not a command), then the second chip-tool sends `move-to-level 50 10 0 0`:

    [TOO]   OnOff: TRUE            (priming)
    [DMG] Subscription established ... MinInterval = 0s MaxInterval = 30s
    [TOO]   CurrentLevel: 128      (priming)
    [TOO]   OnOff: FALSE           (toggle, 11:15:07.3)
    [TOO]   CurrentLevel: 128      (the Off's fade to MinLevel and restore, OnOffTransitionTime 0)
    [TOO]   OnOff: TRUE            (wall switch Report, 11:15:10.35)
    [TOO]   CurrentLevel: 127      (start of the 1 s fade)
    [TOO]   CurrentLevel: 50       (its end; the steps between are quiet)

The first run that day failed (7/10): the restarted DUT left no log and chip-tool's operational
discovery timed out; it did not reproduce in the next two runs or in a restart-only container.

## Deferred command responses: `defer.sh`

    contract/m2-light/defer.sh

The same image, one host-networked container; the DUT listens on UDP 5543 with discriminator 1543
and chip-tool pairs with its QR code (`pairing code`). loom-dut flags make the light's callbacks slow
(`-delay`) or failing (`-fail-onoff`, `-fail-level`); the DUT restarts over the same state between
steps. Logs: `out/m2-defer/`.

1. `-delay 1s`: On (three callbacks: the level coupling sends MinLevel and the level, the first call
   starts at once so it is not coalesced) answers SUCCESS after 2-3.5 s; chip-tool logs the DUT's
   standalone ack about 10 ms after the request and no MRP retransmission; a timed MoveToLevel 77
   answers after 1-1.5 s; Off after 2-3.5 s.
2. `-fail-onoff -fail-level`: On answers FAILURE (0x1) and OnOff reads FALSE again; a second
   chip-tool subscribed to OnOff sees FALSE (priming), TRUE, FALSE; MoveToLevelWithOnOff 200 answers
   FAILURE and CurrentLevel reads 77.
3. `-delay 8s`: On answers TIMEOUT (0x94) after 5 s (`im.DefaultInvokeTimeout`), before chip-tool's own
   response timeout; the late callback succeeds and OnOff reads TRUE.

### Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64): PASS (15/15), two runs

    == on-slow: Status=0x0, 3.02 s, retransmissions 0
    == level-slow: Status=0x0, 1.02 s, retransmissions 0
    == off-slow: Status=0x0, 3.02 s, retransmissions 0
    == on-fail: Status=0x1, 0.02 s, retransmissions 0
    == level-fail: Status=0x1, 0.02 s, retransmissions 0
    == on-hang: Status=0x94, 5.02 s, retransmissions 0

The first run had 2 s callbacks: On and Off then need about 6 s of callbacks and got TIMEOUT at 5 s,
as designed; the timings above are with 1 s.

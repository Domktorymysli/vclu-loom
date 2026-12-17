# M3 bridge interop with chip-tool (manual)

    contract/m3-bridge/run.sh

Builds `cmd/loom-dut` for linux/arm64 and runs it with `-bridge` (Aggregator on endpoint 1, plug-1 2,
light-1 3, dimmer-1 4, temp-1 5, hum-1 6, contact-1 7, occupancy-1 8, button-1 9, cover-1 10) on UDP 5544 with
discriminator 1544, avahi and `chip-tool` from the `chip-cert-bins` image `contract/cert/run.sh`
pins, in one host-networked container (see `contract/m1/README.md`). chip-tool commissions node
0x12344321 with the DUT's QR code (`pairing code`), reads the PartsLists, a bridged plug's
DeviceTypeList and Bridged Device Basic Information, toggles the plug, reads both measurements,
reads Reachable and the ReachableChanged event after the DUT reports the sensor unreachable
(app pipe). An interactive chip-tool subscribes to the Aggregator's PartsList and every NodeLabel
(endpoint 0xFFFF) while the DUT adds "extra" (SIGUSR2), renames it (app pipe) and removes it
(SIGUSR2); then endpoint 10 answers UNSUPPORTED_ENDPOINT, and after a restart over the same state
the devices are on the same endpoints. A toggle of the plug while the DUT reports it unreachable
answers FAILURE. 20 checks. Logs: `out/m3-bridge/`.

Needs Docker and the image (arm64 only). Not in CI.

Since the window covering (cover-1, endpoint 10), the thermostat (thermostat-1, 11), the fan
(fan-1, 12), the color light (color-1, 13), the air conditioner (ac-1, 14) and the light sensor (lux-1, 15) "extra" comes on endpoint 16 and the checks expect 2..15; the results below were taken before, with 2..9 and "extra" on 10.

## Result on 15.12.2026 (M-series Mac, Docker Desktop, arm64): PASS (19/19)

Commissioned with `MT:Y.K90AFN00.20648G00`; PartsList of 0 `[1..9]`, of 1 `[2..9]`; endpoint 2
DeviceTypeList `{266, 4}, {19, 3}`; NodeLabel `Plug`, a 32-character UniqueID, Reachable TRUE;
toggle `Status=0x0` and OnOff TRUE; MeasuredValue 2150 and 4500; Reachable FALSE and a
ReachableChanged event with ReachableNewValue FALSE. The subscriber got PartsList 8 entries
(priming), 9 entries with endpoint 10 and its NodeLabel `Extra plug` in the same report, NodeLabel
`Garage socket` after the rename, 8 entries after the removal; endpoint 10 then answered
UNSUPPORTED_ENDPOINT (0x7f). After the restart: PartsList `[2..9]`, endpoint 9 NodeLabel `Button`.

## Home Assistant's Matter server (`ha.sh`): PASS (8/8) on 15.12.2026

    contract/m3-bridge/ha.sh

chip-tool (fabric A) commissions `loom-dut -bridge` (UDP 5546, discriminator 1546) and opens an enhanced
window; `python-matter-server:stable` (fabric B) commissions with its QR code through `../m2-ha/ws.py`
(new `attrs` op). matter-server's node had the Aggregator's PartsList `[2..9]`, the eight NodeLabels,
temperature 2150 and Bridged Node (19) on the plug; its Toggle of the plug was read back by chip-tool
as OnOff TRUE; when the DUT added "extra" (SIGUSR2) matter-server reported `1/29/3` with endpoint 10
and then read the whole new endpoint (`10/29/0` `[{266, 4}, {19, 3}]`, `10/57/5` `Extra plug`).

## After the deferred responses (rebased on m3/defer), 15.12.2026

`run.sh`: PASS (20/20), the new check included (`onoff toggle` of plug-1 while unreachable:
`Status=0x1`, FAILURE). `ha.sh`: PASS (8/8). The checks no longer use `grep -q` after a pipe: under
`pipefail` it could end `sed` early (SIGPIPE) and fail a check whose output was right.

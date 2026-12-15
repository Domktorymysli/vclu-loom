# M5 controller interop (manual)

    contract/m5/run.sh               # parts a b c d
    M5_PARTS="a c" contract/m5/run.sh

Builds `cmd/loom` (our controller as a CLI: every run is a new process over one store, so CASE
resumption across controller restarts is exercised) and `cmd/loom-dut` for linux/arm64, and runs
them with avahi, `chip-tool` and the connectedhomeip example apps of the `chip-cert-bins` image
that `contract/cert/run.sh` pins, in one host-networked container (see `contract/m1/README.md`);
part d adds python-matter-server in its own container. Attestation: `-test-devices` (CHIP's test
PAAs and development CDs). Ports 5551-5557 and 5587, discriminators 155x; containers
`loom-m5-*-$$`, removed on exit. Logs: `out/m5/`.

- a: `chip-lighting-app` (VID 0xFFF1, PID 0x8001): commission by QR code over DNS-SD, Basic
  Information, toggle and read OnOff, subscribe and see a toggle made in the same run, a new
  controller process resumes CASE and resubscribes, then the app restarts under a live
  subscription (max interval 5 s): liveness lapses, the controller resubscribes.
- b: `loom-dut -bridge`: commission by manual code at `[::1]:5553` (no commissionable discovery,
  the phone hand-off path), PartsList, Bridged Device Basic Information, a wall toggle (SIGUSR1)
  seen by a subscription, a toggle of the bridged plug.
- c: `chip-all-clusters-app`: chip-tool commissions it and opens an enhanced window, our
  controller joins as second admin; our controller opens a window and chip-tool with another
  commissioner name (a third fabric) joins; our RemoveFabric leaves two.
- d: `loom-dut -light`: our controller commissions and opens a window, python-matter-server joins
  through it and turns the light on; our controller reads it.

Needs Docker and the images (arm64 only). Not in CI.

## Result on 15.12.2026 (M-series Mac, Docker Desktop, arm64): PASS (28/28)

a: the app's QR code; commissioned (PASE over the link-local address,
CASE at the ULA), `VendorName "TEST_VENDOR"`, OnOff `true` after the toggle, the next run's CASE
`resumed true`; the subscription got the priming report and `false` after its toggle; the next
process resumed CASE, resubscribed and saw `true`; after `pkill chip-lighting-app` and a restart
the subscription reported `no response (liveness)` 18 s later, resumed CASE (the app keeps its
resumption records) and was established again. b: PASE at `[::1]:5553`, CASE at the ULA found by
operational DNS-SD, PartsList of endpoint 1 `[2..9]`, NodeLabel `"Plug"`, the wall toggle
reported. c: chip-tool `Device commissioning completed with success`, our controller at fabric
index 2, chip-tool read our On (`OnOff: TRUE`), chip-tool `beta` joined through our window,
`Fabrics: 3 entries`, our RemoveFabric left `CommissionedFabrics: 2`. d: matter-server's
`commission_with_code` gave node 1, its On was read by our controller as `true`, the light had 2
fabrics.

The first run of part c failed (11/15) on the script: chip-tool wants `--commissioner-name` after
the command's arguments.

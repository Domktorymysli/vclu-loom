# Certification test runner

    contract/cert/run.sh <list-file> <dut>
    make contract-cert-selftest

`run.sh` starts one container from the pinned `connectedhomeip/chip-cert-bins` image
with host networking, runs dbus and avahi in it (the python controller discovers over
avahi; `CERT_HOST_DBUS=1` uses the host's instead), and runs each TC of the list with
on-network commissioning. It prints a table and exits non-zero if any TC fails. Logs
go to `out/cert/`. Options are documented at the top of `run.sh`.

DUT forms:

- `image:<command>`: a reference app from the image, fresh state per TC,
  e.g. `image:/root/apps/chip-all-clusters-app`;
- `<command>`: our device on the host, fresh state per TC (gets `CERT_DISCRIMINATOR`,
  `CERT_PASSCODE`, `CERT_STATE_DIR`); needs Linux, where host networking is real;
- `host:port`: a device already running; the first TC commissions it and the others
  reuse that fabric. The harness has no commission-by-IP option any more, so it finds
  the device by discriminator over DNS-SD; host:port only documents which device.

Lists: `selftest.txt` (three quick TCs the reference app passes), `m1.txt` (what M1
must pass, commented out until our device exists).

Device attestation uses the CHIP test PAAs in
`third_party/connectedhomeip/credentials/paa-root-certs` (not in the image).

## Self-test

`make contract-cert-selftest` (`selftest.sh`) asserts three outcomes:

1. `selftest.txt` against `chip-all-clusters-app`: all PASS;
2. the same app started with another passcode than the tests use: FAIL with
   "commissioning failed: Failed to verify peer's MAC ...";
3. a DUT that exits at once (`image:/bin/false`): FAIL with "DUT is not running".

Run on 13.12.2026 on an M-series Mac (Docker Desktop 29, arm64): all three as expected,
about 95 s. TC_IDM_1_2, TC_SC_3_6 and TC_OPCREDS_3_1 PASS in 13-25 s each.

## Known limits

- Image: tag `5de501020570e0d9d3fd1facd65e0775790e2b44` (newest on 13.12.2026,
  ~0.6 GB download, 1.9 GB unpacked). Every one of the 106 published tags is
  linux/arm64 only; there is no amd64 tag. An amd64 runner needs an arm64 runner
  instead, qemu emulation, or a local build of connectedhomeip
  `integrations/docker/images/chip-cert-bins`.
- The self-hosted runner has about 4 GB free, so the workflow
  (`.github/workflows/contract-cert.yml`) is manual (`workflow_dispatch`) until the
  disk is enlarged.
- Some TCs fail against the reference app with default arguments, so they are not in
  `selftest.txt`: TC_BINFO_2_1 (all-clusters-app reports ManufacturingDate
  2020-01-01, before the first Matter release) and TC_CGEN_2_4 (upstream CI runs it
  against all-devices-app). Upstream CI arguments are in each TC's header
  (`=== BEGIN CI TEST ARGUMENTS ===`); some also pass a PICS file
  (`src/app/tests/suites/certification/ci-pics-values`), which is not vendored yet.
- On Docker Desktop for Mac host networking reaches the VM, not the LAN reliably,
  so a host-command DUT on macOS is untested; reference apps inside the image work.

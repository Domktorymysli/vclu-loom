# Adding loom-dut to Home Assistant from an iPhone (to do together)

Status: plan, 14.12.2026. Nothing here has been tried with a phone. What is verified comes from
`contract/m2-ha` (python-matter-server in Docker commissioning loom-dut by QR code); every step about
iOS or the HA app is marked **assumption** until we run it.

## What is verified

- python-matter-server 8.1.0 (the server behind HA's Matter integration) commissions loom-dut `-light`
  with CHIP's development attestation (VID 0xFFF1, PID 0x8000), reads it, toggles and dims it,
  subscribes to everything, and reconnects after a DUT restart with CASE resumption.
- It trusts the test PAA without extra options: its PAA fetch always adds connectedhomeip's
  `Chip-Test*` roots ("treated as production", `paa_certificates.py`), and the CHIP verifier accepted
  the test Certification Declaration.
- Multi-admin works: a second controller can join through an enhanced or basic commissioning window.

## Why not the Docker setup

On a Mac, `--network host` is the Docker Desktop VM's network, not the Mac's: a phone on Wi-Fi cannot
see the DUT's mDNS or reach its UDP port. For this test loom-dut must run where the phone and HA can
reach it over IPv6 link-local on the same LAN segment:

- natively on the Mac: `go run ./cmd/loom-dut -light -interface en0` (the mDNS responder builds for
  darwin with SO_REUSEPORT next to mDNSResponder; **assumption**: not run natively yet, and macOS may
  ask to allow incoming connections for the binary), or
- on a Pi: `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o loom-dut ./cmd/loom-dut`, copy it,
  run `./loom-dut -light -interface eth0 -store ~/loom-dut-state` (wlan0 when on Wi-Fi).

Defaults: UDP 5540, passcode 20202021, discriminator 3840. The DUT prints its QR and manual codes at
start. If another Matter test device with the same passcode is in commissioning mode on the LAN, give
this one another discriminator whose top 4 bits differ (e.g. `-discriminator 1234`): the manual code
carries only those 4 bits.

## Prerequisites

- Home Assistant on the same LAN with the Matter integration and its Matter server (add-on, or the
  container with `--network host`); IPv6 enabled on the HA host interface (link-local is enough).
- iPhone on the same Wi-Fi/VLAN, no client isolation, Bluetooth on (**assumption**: iOS may want it
  even for an on-network device; loom-dut has no BLE, its payload says on-network only).
- HA companion app on the iPhone, signed in to this HA; iOS version that supports Matter in the HA app
  (**assumption**: iOS 16.1 or later, as the HA docs said at the time of writing).
- loom-dut started with a fresh state directory (a new one opens the commissioning window), running
  until the end.
- Firewall on the DUT host lets in UDP 5540 and mDNS (UDP 5353).

## Steps

1. Start loom-dut as above; note the QR and manual codes it prints. Render the QR for the phone, e.g.
   `qrencode -t ANSIUTF8 'MT:...'` in the terminal, or type the manual code.
2. On the HA server, watch the Matter server log (add-on log, or `docker logs -f <matter-server>`).
3. iPhone: HA app, Settings, Devices & services, Devices, Add device, "Add Matter device".
   **Assumption**: the app hands over to Apple's Matter sheet ("Add Accessory"), which scans the QR or
   takes the code.
4. **Assumption**: iOS warns "Uncertified Accessory" for a test VID; choose to add it anyway.
5. **Assumption** (how we understand the flow, unverified): iOS commissions the device itself, then
   opens a commissioning window for HA, and HA's Matter server joins as an admin. In loom-dut's log
   this would look like: `PASE established`, `commissioned: fabric 1` (the phone's or Apple's fabric),
   then `commissioning window open`, a second `PASE established` and `commissioned: fabric 2` (HA).
   Write down what really appears.
6. In HA: the light appears as an entity; toggle and dim it, and press SIGUSR1 on loom-dut
   (`kill -USR1 <pid>`, the wall switch) to see HA follow.
7. Read back the fabrics with chip-tool if a Docker setup can reach the DUT, or from the HA device
   page (Matter info); record how many fabrics the phone left behind.

## What to record

- iOS version, HA and Matter server versions, where loom-dut ran.
- The loom-dut log from start to the first toggle (PASE, CASE, fabrics, windows).
- Any iOS message and where it stopped; the Matter server log around the commissioning.
- Whether an Apple fabric stays on the DUT after HA has it (CommissionedFabrics).

## Cleanup

Remove the device in HA (**assumption**: its remove_node sends RemoveFabric for its own fabric); stop loom-dut and delete its state
directory so the next run starts uncommissioned.

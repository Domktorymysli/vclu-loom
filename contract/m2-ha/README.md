# M2 multi-admin with Home Assistant's Matter server (manual)

    contract/m2-ha/run.sh

Two host-networked containers on the Docker VM: the `chip-cert-bins` image that `contract/cert/run.sh`
pins (loom-dut `-light`, avahi, chip-tool: fabric A) and `ghcr.io/home-assistant-libs/python-matter-server:stable`
(8.1.0, CHIP SDK 2025.7.0: fabric B), driven over its WebSocket API by `ws.py` (aiohttp from the image).
The DUT listens on UDP 5542 with discriminator 3842, so it does not meet other DUTs on the VM.
matter-server gets only CHIP's test PAA (`third_party/connectedhomeip/credentials`) and a fresh
`.version`, so it does not fetch the DCL roots; it still fetches vendor names from the DCL at start
(a warning when offline). Its storage lives in the container and goes with it. Logs: `out/m2-ha/`,
`matter-server.log` among them. Needs Docker and both images (arm64). Not in CI. Takes about 1 min.

Steps and checks:

1. `chip-tool pairing onnetwork-long` commissions node 0x12344321 (fabric A).
2. `chip-tool pairing open-commissioning-window <node> 1 300 1000 3842`: OpenCommissioningWindow with a
   fresh verifier; WindowStatus reads 1 (EnhancedWindowOpen).
3. matter-server `commission_with_code` with the window's QR code (`network_only`), then its interview;
   the DUT logs fabric 2.
4. Fabrics (unfiltered) lists 2 entries; matter-server sends Toggle and MoveToLevelWithOnOff 100 and
   chip-tool reads OnOff TRUE, CurrentLevel 100; chip-tool's Toggle reaches matter-server's
   subscription as `attribute_updated 1/6/0 false`.
5. The DUT stops (SIGINT) and starts over the same store: matter-server marks the node unavailable on
   the ShutDown event, resubscribes, and fabric B's CASE is a resumption; chip-tool's Toggle reaches
   matter-server again (`1/6/0 true`), matter-server sets level 50 and chip-tool reads it.
6. chip-tool RemoveFabric of B's index: NOCResponse OK, CommissionedFabrics 1, matter-server's next
   command times out, chip-tool still toggles.
7. chip-tool OpenBasicCommissioningWindow 180 s (timed invoke), WindowStatus 2; matter-server
   commissions again with the DUT's own QR code; the DUT logs fabric 3, Fabrics lists 2 entries,
   matter-server's Toggle works.

The QR code is used, not the manual code: a manual code carries only the top 4 bits of the
discriminator, so 3842 matches any DUT with 3840 and the default passcode. On the first run, step 7
with the manual code commissioned another agent's DUT on the VM instead of ours (our DUT logged no
PASE); the run now uses QR codes and checks that our DUT logs the new fabric.

## Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64): PASS (24/24), two runs in a row (23/23 before the basic WindowStatus check was added)

    PASS 3 matter-server commission_with_code (fabric B)      Fabrics: 2 entries (NodeID 305414945 index 1, NodeID 1 index 2)
    {"event": "attribute_updated", "data": [1, "1/6/0", false]}   chip-tool's toggle, seen by matter-server
    <Node:1> Subscription succeeded with report interval [1, 60]
    <Node:1> Marked node as unavailable                          the DUT's ShutDown event
    <Node:1> Forcing subscription timeout in 5s
    <Node:1> Subscription failed with CHIP Error 0x00000032: Timeout, resubscription attempt 0
    <Node:1> Re-Subscription succeeded                           0.2 s after the forced timeout
    DUT: CASE established: fabric 2, peer node 000000000001B669, resumed true
    {"event": "attribute_updated", "data": [1, "1/6/0", true]}    after the restart
    RemoveFabric: NOCResponse statusCode 0, fabricIndex 2; CommissionedFabrics: 1
    matter-server device_command: CHIP Error 0x00000032: Timeout (the DUT drops the removed fabric's session)
    OpenBasicCommissioningWindow Status=0x0; matter-server node 2 on fabric index 3

No library change was needed: Administrator Commissioning (both windows), multi-fabric
Operational Credentials and CASE resumption worked against the CHIP 2025.7 controller as they were.

What matter-server does that chip-tool's contract runs did not:

- one long-lived controller: CASE **resumption** (Sigma2_Resume) after the DUT restarted, the first
  time our responder resumed against CHIP outside unit tests;
- a wildcard interview (`[()]`, not fabric-filtered) and a wildcard subscription to all attributes and
  all events (urgent), report interval [1, 60], with auto-resubscribe;
- reacts to the BasicInformation ShutDown event: marks the node unavailable and forces a
  resubscription after 5 s instead of waiting for the liveness timeout;
- the same default fabric ID (1) and VID (0xFFF1) and controller node ID (0x1B669) as chip-tool;
  the fabrics differ only by root key, which the DUT handles.

Not shown: subscription resumption on the DUT side (matter-server resubscribed itself), the
matter-server behaviour after B is removed beyond the failed command (it keeps retrying CASE), HA
itself (only its Matter server), a phone (see `docs/notes/ha-iphone.md`).

## Slow callbacks (deferred responses), 14.12.2026: PASS (24/24)

`DUT_FLAGS="-delay 1s" contract/m2-ha/run.sh`: every light callback takes 1 s, so commands are
answered only after it (up to about 3 s for On/Off with the level coupling). matter-server 8.1.0 passes
no `interaction_timeout_ms` to the SDK's `SendCommand`, so it waits CHIP's computed timeout (round trip
+ 2 s); all its commands succeeded, no MRP retransmission. The plain run passed 24/24 the same day.

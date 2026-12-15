# PASE interop with chip-tool (manual)

    contract/pase/run.sh

Builds `contract/pase/dut` for linux/arm64 and runs it and `chip-tool` (from the
`chip-cert-bins` image that `contract/cert/run.sh` pins) in one container, over loopback,
so it also works with Docker Desktop on macOS. `chip-tool pairing already-discovered`
runs PASE with Test Set #01 (passcode 20202021, 1000 iterations, salt "SPAKE2P Key
Salt") against the DUT at `[::1]:5540`.

`dut` is not a Matter device: it answers PASE (`securechannel.Responder`) and exits 0 as
soon as a message arrives encrypted on the new PASE session. chip-tool's next step after
PASE is an Interaction Model request over that session, so a decrypted request proves both
sides derived the same keys. Commissioning then fails on the chip-tool side (no
clusters), which is expected. Logs: `out/pase/dut.log`, `out/pase/chip-tool.log`.

Needs Docker and the image (pulled by `contract/cert/run.sh`, arm64 only). Not in CI.

Run on 14.12.2026 on an M-series Mac (Docker Desktop, arm64): PASS. chip-tool logged
"PASE establishment successful" and the DUT decrypted the first Interaction Model
message (opcode 0x02, ReadRequest) on its PASE session.

Once the device has mDNS and the commissioning clusters, this check is replaced by the
certification TCs in `contract/cert/m1.txt`.

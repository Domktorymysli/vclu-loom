# M1 interop with chip-tool (manual)

    contract/m1/run.sh                    # pairing onnetwork-long (DNS-SD, discriminator 3840)
    M1_PAIRING=address contract/m1/run.sh # pairing already-discovered at ::1 port 5540

Builds `cmd/loom-dut` for linux/arm64 and runs it, avahi and `chip-tool` (from the
`chip-cert-bins` image that `contract/cert/run.sh` pins) in one container with host networking, so
all three share one network namespace. The DUT uses CHIP's development attestation credentials
(VID 0xFFF1, PID 0x8000, `internal/devcreds`), passcode 20202021, discriminator 3840, and
advertises with our own mDNS responder (`mdns` via `node.MDNS`). chip-tool commissions node
0x12344321, then `chip-tool basicinformation read vendor-name|product-name|software-version
0x12344321 0` runs three times, each a new process with a new CASE session. Passes when chip-tool
prints "Device commissioning completed with success" and the three values. Logs: `out/m1/`.

Host networking is needed: on Docker Desktop a bridged container's eth0 has no IPv6 (and `/proc/sys`
is read-only, so it cannot be enabled), while Matter's DNS-SD is IPv6 only. The DUT then listens
on the Docker VM's port 5540 and answers mDNS on all of the VM's links.

Needs Docker and the image (arm64 only). Not in CI.

## Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64): PASS

`pairing onnetwork-long`: chip-tool found the DUT by `_L3840` over our mDNS, ran PASE, read the
commissioning attributes, ArmFailSafe, the attestation chain and AttestationRequest
(AttestationVerification passed), CSRRequest, AddTrustedRootCertificate, AddNOC, resolved our
`_matter._tcp` record, opened CASE and got CommissioningComplete errorCode=0: "Device commissioning
completed with success". The reads printed `VendorName: vclu-loom`, `ProductName: loom test
device`, `SoftwareVersion: 1`, each over a new CASE session.

Not shown by this run: CASE resumption. chip-tool, a new process for each read, started fresh
Sigma1 handshakes and never offered resumption, so Sigma2_Resume against CHIP is still only
tested in memory (`securechannel`).

Earlier runs on the same day failed at operational discovery: first with `avahi-publish` standing
in for our responder (chip-tool's Avahi resolve failed), then with our responder in a bridged
container, where nothing was advertised because eth0 had no IPv6 address. Both were container
setup, not stack bugs; host networking fixed them.

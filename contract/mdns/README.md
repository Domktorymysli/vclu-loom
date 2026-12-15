# mDNS interop checks (manual)

Not in CI: they need real multicast. `dut` (this directory) advertises a commissionable
node with `mdns.Responder` on `mdns.UDPNetwork`, or browses with `mdns.Browser`:

    go build -o dut ./contract/mdns/dut
    ./dut -instance DD200C20D25AE5F7 -host B75AFB458ECD -for 30s     # advertise
    ./dut -browse _matterc._udp.local -for 10s                       # browse
    ./dut -lookup <instance>._matter._tcp.local -for 10s             # SRV/TXT lookup

Flags: `-discriminator`, `-vendor`, `-product`, `-cm`, `-port`, `-iface en0,...`, `-ipv4`,
`-operational <cfid>-<node>` (also advertise an operational instance).

## 1. macOS mDNSResponder sees our advertisement

With `./dut -instance DD200C20D25AE5F7 -host B75AFB458ECD -for 30s` running:

    dns-sd -B _matterc._udp
    dns-sd -B _matterc._udp,_L840
    dns-sd -B _matterc._udp,_CM
    dns-sd -L DD200C20D25AE5F7 _matterc._udp
    dns-sd -Gv6 B75AFB458ECD.local

Expected: `Add ... DD200C20D25AE5F7` in all three browses (on each interface the dut uses);
the lookup gives `B75AFB458ECD.local.:5540` and the TXT `D=840 VP=65521+32768 CM=1 SII=500
SAI=300`; `-Gv6` gives the interface's link-local address, and the A lookup it also makes
answers "No Such Record" (our NSEC). When the dut stops, `dns-sd -B` prints `Rmv` (goodbye).

Result 14.12.2026, macOS (Darwin 25, M-series), en0 and bridge100: all as expected.
Re-run after the review fixes (source check, rate limit, bounded state), same day: same
result, goodbye also removes the AAAA records.

## 2. Our browser sees mDNSResponder's registration

    dns-sd -R 1122334455667788 _matterc._udp,_L1234,_CM . 11111 D=1234 CM=2 VP=123+456 &
    ./dut -browse _L1234._sub._matterc._udp.local -for 6s

Expected: `1122334455667788._matterc._udp.local -> <mac>.local:11111 [addresses] TXT
["D=1234" "CM=2" "VP=123+456"]`. Result 14.12.2026: as expected.

## 3. connectedhomeip tools in Docker (chip-cert-bins image)

Docker Desktop's host network is the Linux VM, so everything runs in one container with
`--network host` (see `contract/cert/README.md` for the image, linux/arm64 only). Build
`CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dut-linux ./contract/mdns/dut`, mount
it at `/work`, then in the container (after `dbus-daemon --system --fork` and
`avahi-daemon --daemonize --no-chroot`):

    ./dut-linux -discriminator 3001 -vendor 65521 -product 32769 -instance 0123456789ABCDEF -host 0A0B0C0D0E0F -for 40s &
    avahi-browse -rpt _matterc._udp
    /root/apps/chip-tool discover commissionables --storage-directory /tmp/ct
    /root/apps/chip-tool discover find-commissionable-by-long-discriminator 3001 --storage-directory /tmp/ct
    /root/apps/chip-all-clusters-app --discriminator 3002 --KVS /tmp/acs.kvs &
    ./dut-linux -browse _matterc._udp.local -for 6s
    ./dut-linux -browse _L3002._sub._matterc._udp.local -for 5s

Result 14.12.2026 (image tag `5de501020570e0d9d3fd1facd65e0775790e2b44`):

- avahi resolves our instance on every interface with host, port and all TXT keys;
- `chip-tool discover commissionables` reports hostname `0A0B0C0D0E0F`, port 5540,
  vendor 65521, product 32769, long discriminator 3001, instance `0123456789ABCDEF`,
  commissioning mode 1, MRP idle 500 ms and active 300 ms;
- `find-commissionable-by-long-discriminator 3001` finds it through the `_L3001` subtype;
- our browser resolves `chip-all-clusters-app` (`D=3002 DT=257 PH=33 VP=65521+32769 CM=1`,
  host, port 5540, addresses) by type and by its `_L3002` subtype.

Not checked yet: commissioning over this advertisement (needs the rest of M1), operational
discovery by chip-tool after commissioning, and a device on a real LAN (no Matter nodes
answered `_matter._tcp` on the test network).

#!/usr/bin/env bash
# Manual M1 interop check (not in CI): chip-tool from the chip-cert-bins image
# commissions cmd/loom-dut over IP inside one container, then reads Basic
# Information over CASE.
#
#   contract/m1/run.sh
#
# Passes when chip-tool reports "Device commissioning completed with success" and
# reads VendorName, ProductName and SoftwareVersion. The DUT advertises with
# its own mDNS responder (mdns package) in the container's network namespace.
# Environment: M1_IMAGE (default: the image contract/cert pins), M1_ADDR (default ::1).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M1_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
ADDR=${M1_ADDR:-::1}
# onnetwork-long finds the DUT by discriminator over DNS-SD; M1_PAIRING=address uses its address.
if [ "${M1_PAIRING:-onnetwork}" = address ]; then PAIRING="already-discovered 0x12344321 20202021 $ADDR 5540"
else PAIRING="onnetwork-long 0x12344321 20202021 3840"; fi
NODE=0x12344321
OUT=$ROOT/out/m1
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/*.log "$OUT"/result
# The image is linux/arm64 only.
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut)

# chip-tool needs dbus and avahi at start-up (as in contract/cert/run.sh); the DUT publishes through avahi too.
# Host networking (as contract/cert): a bridged container's eth0 has no IPv6 on Docker Desktop,
# and Matter's DNS-SD is IPv6. DUT, avahi and chip-tool share the namespace.
docker run --rm --platform linux/arm64 --network host \
  -v "$OUT:/out" --entrypoint bash "$IMAGE" -c "
  mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits
  sleep 1
  /out/loom-dut -listen '[::]:5540' -store /tmp/dut > /out/dut.log 2>&1 &
  dut=\$!
  sleep 1
  timeout 120 /root/apps/chip-tool pairing $PAIRING > /out/pairing.log 2>&1 || true
  for a in vendor-name product-name software-version; do
    timeout 60 /root/apps/chip-tool basicinformation read \$a $NODE 0 > /out/read-\$a.log 2>&1 || true
  done
  kill \$dut || true
"

echo "== dut (last 40 lines)"; tail -40 "$OUT/dut.log"
echo "== chip-tool pairing"; grep -E "commissioning completed|Commissioning complete|Error|error|Failed|Timeout|stage '" "$OUT/pairing.log" | tail -25 || true
ok=0
grep -q "Device commissioning completed with success" "$OUT/pairing.log" && ok=$((ok+1))
for a in vendor-name product-name software-version; do
  echo "== chip-tool read $a"; grep -E "\[TOO\]   [A-Za-z]+: |Error|error" "$OUT/read-$a.log" | tail -5 || true
  grep -qE "\[TOO\]   [A-Za-z]+: " "$OUT/read-$a.log" && ok=$((ok+1))
done
if [ "$ok" = 4 ]; then
  echo "PASS: chip-tool commissioned loom-dut and read Basic Information over CASE"
else
  echo "FAIL ($ok/4): see $OUT/*.log"
  exit 1
fi

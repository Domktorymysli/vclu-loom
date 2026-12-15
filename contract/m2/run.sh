#!/usr/bin/env bash
# Manual M2a interop check (not in CI): subscriptions and events against chip-tool from
# the chip-cert-bins image, in one container with host networking (as contract/m1).
#
#   contract/m2/run.sh
#
# chip-tool commissions cmd/loom-dut, reads the StartUp event, subscribes to NodeLabel
# (min 1 s, max 10 s) in interactive mode, a second chip-tool process (its own copy of
# the controller storage) writes NodeLabel, and the subscription must report the new value
# and then an empty liveness report within the max interval (chip-tool refreshes its liveness timer).
# Environment: M2_IMAGE (default: the image contract/cert pins).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M2_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
NODE=0x12344321
OUT=$ROOT/out/m2
NAME=loom-m2-$$
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut)
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

docker run --rm --name "$NAME" --platform linux/arm64 --network host \
  -v "$OUT:/out" --entrypoint bash "$IMAGE" -c "
  mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits
  sleep 1
  /out/loom-dut -listen '[::]:5540' -store /tmp/dut > /out/dut.log 2>&1 &
  dut=\$!
  sleep 1
  timeout 120 /root/apps/chip-tool pairing onnetwork-long $NODE 20202021 3840 > /out/pairing.log 2>&1 || true
  timeout 60 /root/apps/chip-tool basicinformation read-event start-up $NODE 0 > /out/read-event.log 2>&1 || true
  mkdir -p /tmp/second && cp /tmp/chip_* /tmp/second/
  ( echo 'basicinformation subscribe node-label 1 10 $NODE 0'; sleep 22; echo quit ) |
    timeout 60 /root/apps/chip-tool interactive start > /out/subscribe.log 2>&1 &
  sub=\$!
  sleep 5
  timeout 60 /root/apps/chip-tool basicinformation write node-label kitchen $NODE 0 --storage-directory /tmp/second > /out/write.log 2>&1 || true
  wait \$sub || true
  kill -TERM \$dut || true
  sleep 1
"

echo "== dut (last 30 lines)"; tail -30 "$OUT/dut.log"
ok=0
grep -q "Device commissioning completed with success" "$OUT/pairing.log" && ok=$((ok+1))
echo "== chip-tool read-event start-up"; grep -E "\[TOO\].*(Event|Priority|StartUp|SoftwareVersion)|Error" "$OUT/read-event.log" | tail -8 || true
grep -qE "\[TOO\] +SoftwareVersion: 1" "$OUT/read-event.log" && ok=$((ok+1))
echo "== chip-tool write node-label (second process)"; grep -E "status|Status|Error" "$OUT/write.log" | tail -4 || true
echo "== chip-tool subscribe node-label 1 10 (interactive)"; grep -E "Subscription established|NodeLabel|Error|error" "$OUT/subscribe.log" | tail -8 || true
grep -q "Subscription established" "$OUT/subscribe.log" && ok=$((ok+1))
grep -qE "\[TOO\] +NodeLabel: kitchen" "$OUT/subscribe.log" && ok=$((ok+1))
live=$(grep -c "Refresh LivenessCheckTime" "$OUT/subscribe.log" || true)
echo "== liveness refreshes: $live (priming, the change, then every max interval)"
[ "$live" -ge 3 ] && ok=$((ok+1))
if [ "$ok" = 5 ]; then
  echo "PASS: StartUp event read; the subscription reported NodeLabel written by another chip-tool and stayed alive"
else
  echo "FAIL ($ok/5): see $OUT/*.log"
  exit 1
fi

#!/usr/bin/env bash
# Manual M2 light interop check (not in CI): chip-tool from the chip-cert-bins image
# commissions cmd/loom-dut -light, toggles On/Off and moves the level on endpoint 1,
# reads both back, restarts the DUT over the same state directory and reads again.
#
#   contract/m2-light/run.sh
#
# Passes when commissioning succeeds, both commands answer SUCCESS, and OnOff TRUE and
# CurrentLevel 128 are read before and after the restart; then an interactive chip-tool
# subscribes to OnOff and CurrentLevel while a second chip-tool toggles, the DUT reports
# a wall switch (SIGUSR1, an application Report) and the second chip-tool sets level 50:
# the subscriber must see OnOff TRUE, FALSE, TRUE and CurrentLevel 50. Logs: out/m2-light/.
# Environment: M2_IMAGE (default: the image contract/cert pins).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M2_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
NODE=0x12344321
OUT=$ROOT/out/m2-light
NAME=loom-m2-light-$$
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut)

trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
# Host networking as contract/m1 (Matter DNS-SD is IPv6; bridged eth0 has none on Docker Desktop).
docker run --rm --name "$NAME" --platform linux/arm64 --network host \
  -v "$OUT:/out" --entrypoint bash "$IMAGE" -c "
  mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits
  sleep 1
  ct() { log=\$1; shift; timeout 60 /root/apps/chip-tool \"\$@\" > /out/\$log.log 2>&1 || true; }
  /out/loom-dut -light -listen '[::]:5540' -store /tmp/dut > /out/dut-1.log 2>&1 &
  dut=\$!
  sleep 1
  timeout 120 /root/apps/chip-tool pairing onnetwork-long $NODE 20202021 3840 > /out/pairing.log 2>&1 || true
  ct parts descriptor read parts-list $NODE 0
  ct devtypes descriptor read device-type-list $NODE 1
  ct toggle onoff toggle $NODE 1
  ct move levelcontrol move-to-level 128 10 0 0 $NODE 1
  sleep 2
  ct onoff-1 onoff read on-off $NODE 1
  ct level-1 levelcontrol read current-level $NODE 1
  kill \$dut; wait \$dut 2>/dev/null || true
  /out/loom-dut -light -listen '[::]:5540' -store /tmp/dut > /out/dut-2.log 2>&1 &
  dut=\$!
  sleep 3
  ct onoff-2 onoff read on-off $NODE 1
  ct level-2 levelcontrol read current-level $NODE 1
  # Subscriptions: one chip-tool subscribes (interactive), a second one (own storage copy) commands.
  mkdir -p /tmp/second && cp /tmp/chip_* /tmp/second/
  ( echo 'onoff subscribe on-off 0 30 $NODE 1'; sleep 1
    echo 'levelcontrol subscribe current-level 0 30 $NODE 1 --keepSubscriptions true'; sleep 24; echo quit ) |
    timeout 60 /root/apps/chip-tool interactive start > /out/subscribe.log 2>&1 &
  sub=\$!
  sleep 6
  echo \"toggle at \$(date +%T.%N)\" > /out/steps.log
  ct toggle-2 onoff toggle $NODE 1 --storage-directory /tmp/second
  sleep 3
  echo \"wall switch (SIGUSR1) at \$(date +%T.%N)\" >> /out/steps.log
  kill -USR1 \$dut
  sleep 3
  echo \"move-to-level 50 at \$(date +%T.%N)\" >> /out/steps.log
  ct move-2 levelcontrol move-to-level 50 10 0 0 $NODE 1 --storage-directory /tmp/second
  wait \$sub || true
  kill \$dut || true
"

show() { echo "== $1"; grep -E "$2" "$OUT/$1.log" | tail -${3:-6} || true; }
show pairing "commissioning completed|Error|Failed|Timeout" 5
show parts "\[TOO\]"
show devtypes "\[TOO\]"
show toggle "Received Command Response Status|status|Error" 3
show move "Received Command Response Status|status|Error" 3
for i in 1 2; do show onoff-$i "\[TOO\]   OnOff|Error" 2; show level-$i "\[TOO\]   CurrentLevel|Error" 2; done
echo "== dut before restart (light lines)"; grep -E "light:|commissioned|attribute changed" "$OUT/dut-1.log" | tail -12 || true
echo "== dut after restart (light lines)"; grep -E "light: on|wall switch|CASE established" "$OUT/dut-2.log" | tail -8 || true
echo "== subscriber (interactive chip-tool)"; cat "$OUT/steps.log" 2>/dev/null || true
grep -E "Subscription established|\[TOO\]   (OnOff|CurrentLevel):" "$OUT/subscribe.log" | sed 's/\x1b\[[0-9;]*m//g' | tail -20 || true

ok=0
grep -q "Device commissioning completed with success" "$OUT/pairing.log" && ok=$((ok+1))
for c in toggle move; do grep -q "Received Command Response Status for Endpoint=1 .* Status=0x0" "$OUT/$c.log" && ok=$((ok+1)); done
for i in 1 2; do
  grep -qE "\[TOO\]   OnOff: TRUE" "$OUT/onoff-$i.log" && ok=$((ok+1))
  grep -qE "\[TOO\]   CurrentLevel: 128" "$OUT/level-$i.log" && ok=$((ok+1))
done
# Subscriptions: both established; OnOff TRUE (priming), FALSE (toggle), TRUE (wall Report); CurrentLevel 50.
[ "$(grep -c "Subscription established" "$OUT/subscribe.log" || true)" -ge 2 ] && ok=$((ok+1))
seq=$(grep -oE "\[TOO\]   OnOff: (TRUE|FALSE)" "$OUT/subscribe.log" | awk '{print $3}' | tr '\n' ' ')
echo "== OnOff reports in order: $seq"
[[ "$seq" == *"TRUE FALSE TRUE"* ]] && ok=$((ok+1))
grep -qE "\[TOO\]   CurrentLevel: 50" "$OUT/subscribe.log" && ok=$((ok+1))
if [ "$ok" = 10 ]; then
  echo "PASS: chip-tool toggled and dimmed the light on endpoint 1; OnOff and CurrentLevel survived a restart;" \
    "a subscriber got the toggle, the wall-switch Report and the new level"
else
  echo "FAIL ($ok/10): see $OUT/*.log"
  exit 1
fi

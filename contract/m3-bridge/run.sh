#!/usr/bin/env bash
# Manual M3 bridge interop check (not in CI): chip-tool from the chip-cert-bins image
# commissions cmd/loom-dut -bridge with its QR code and reads, commands and subscribes to
# the bridged devices while one is added, renamed and removed at runtime.
#
#   contract/m3-bridge/run.sh
#
# UDP 5544, discriminator 1544 (apart from the other DUTs). Checks: commissioning by QR;
# PartsList of 0 and of the Aggregator; DeviceTypeList of a bridged plug (On/Off Plug-in
# Unit + Bridged Node); NodeLabel, UniqueID, Reachable; toggle of the plug read back;
# temperature and humidity readings; ReachableChanged after the DUT reports a sensor
# unreachable; FAILURE for a toggle of the plug while it is unreachable; a subscriber to the Aggregator's PartsList and to every NodeLabel sees
# "extra" come (endpoint 16, SIGUSR2), be renamed (app pipe) and go (SIGUSR2); after a
# restart the devices are on the same endpoints. Logs: out/m3-bridge/.
# Environment: M3_IMAGE (default: the image contract/cert pins).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M3_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
NODE=0x12344321
PORT=5544
DISC=1544
OUT=$ROOT/out/m3-bridge
NAME=loom-m3-bridge-$$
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
  dut() { /out/loom-dut -bridge -listen '[::]:$PORT' -discriminator $DISC -store /tmp/dut -app-pipe /tmp/dut-pipe > /out/dut-\$1.log 2>&1 & dut=\$!; }
  pipe() { echo \"\$1\" > /tmp/dut-pipe; }
  dut 1
  sleep 2
  qr=\$(sed -n 's/^QR code: *//p' /out/dut-1.log)
  echo \"QR \$qr\" > /out/steps.log
  timeout 120 /root/apps/chip-tool pairing code $NODE \"\$qr\" > /out/pairing.log 2>&1 || true
  ct parts0 descriptor read parts-list $NODE 0
  ct parts1 descriptor read parts-list $NODE 1
  ct devtypes descriptor read device-type-list $NODE 2
  ct label bridgeddevicebasicinformation read node-label $NODE 2
  ct uniqueid bridgeddevicebasicinformation read unique-id $NODE 2
  ct reachable bridgeddevicebasicinformation read reachable $NODE 2
  ct toggle onoff toggle $NODE 2
  ct onoff onoff read on-off $NODE 16
  ct temp temperaturemeasurement read measured-value $NODE 5
  ct hum relativehumiditymeasurement read measured-value $NODE 6
  pipe '{\"Name\":\"SetReachable\",\"UniqueID\":\"temp-1\",\"Reachable\":false}'
  sleep 1
  ct unreachable bridgeddevicebasicinformation read reachable $NODE 5
  ct reachevent bridgeddevicebasicinformation read-event reachable-changed $NODE 5
  pipe '{\"Name\":\"SetReachable\",\"UniqueID\":\"plug-1\",\"Reachable\":false}'
  sleep 1
  ct toggle-unreachable onoff toggle $NODE 2
  pipe '{\"Name\":\"SetReachable\",\"UniqueID\":\"plug-1\",\"Reachable\":true}'
  sleep 1
  # Subscriptions: an interactive chip-tool subscribes, the DUT changes its set.
  ( echo 'descriptor subscribe parts-list 0 30 $NODE 1'; sleep 1
    echo 'bridgeddevicebasicinformation subscribe node-label 0 30 $NODE 0xFFFF --keepSubscriptions true'; sleep 20; echo quit ) |
    timeout 60 /root/apps/chip-tool interactive start > /out/subscribe.log 2>&1 &
  sub=\$!
  sleep 6
  echo \"add extra (SIGUSR2) at \$(date +%T.%N)\" >> /out/steps.log
  kill -USR2 \$dut
  sleep 3
  echo \"rename extra at \$(date +%T.%N)\" >> /out/steps.log
  pipe '{\"Name\":\"Rename\",\"UniqueID\":\"extra\",\"Label\":\"Garage socket\"}'
  sleep 3
  echo \"remove extra (SIGUSR2) at \$(date +%T.%N)\" >> /out/steps.log
  kill -USR2 \$dut
  wait \$sub || true
  ct extra onoff read on-off $NODE 16
  kill \$dut; wait \$dut 2>/dev/null || true
  dut 2
  sleep 3
  ct parts1-2 descriptor read parts-list $NODE 1
  ct label-2 bridgeddevicebasicinformation read node-label $NODE 9
  kill \$dut || true
"

clean() { sed 's/\x1b\[[0-9;]*m//g' "$OUT/$1.log"; }
show() { echo "== $1"; clean "$1" | grep -E "$2" | tail -${3:-12} || true; }
show pairing "commissioning completed|Error|Failed|Timeout" 5
show parts0 "\[TOO\]"
show parts1 "\[TOO\]"
show devtypes "\[TOO\]"
show label "\[TOO\]"; show uniqueid "\[TOO\]"; show reachable "\[TOO\]"
show toggle "Received Command Response Status|Error" 3
show onoff "\[TOO\]   OnOff|Error" 2
show temp "\[TOO\]   MeasuredValue|Error" 2; show hum "\[TOO\]   MeasuredValue|Error" 2
show unreachable "\[TOO\]   Reachable|Error" 2; show reachevent "\[TOO\]|Error" 6
show extra "status|Status|Error" 3
show parts1-2 "\[TOO\]"; show label-2 "\[TOO\]"
echo "== subscriber (interactive chip-tool)"; cat "$OUT/steps.log" 2>/dev/null || true
clean subscribe | grep -E "Subscription established|\[TOO\]   (PartsList|NodeLabel)|\[TOO\]     \[[0-9]+\]|Endpoint: [0-9]+ Cluster: 0x0000_0039" | tail -60 || true

ok=0
# grep without -q after a pipe: -q can stop sed early (SIGPIPE), which pipefail counts as a failure.
check() { if eval "$2"; then ok=$((ok+1)); echo "ok   $1"; else echo "FAIL $1"; fi; }
parts() { clean "$1" | grep -oE "\[TOO\]     \[[0-9]+\]: [0-9]+" | awk '{print $3}' | tr '\n' ' ' | sed 's/ $//'; }
check "commissioned with the QR code" 'grep -q "Device commissioning completed with success" "$OUT/pairing.log"'
check "root PartsList 1..15" '[ "$(parts parts0)" = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15" ]'
check "Aggregator PartsList 2..15" '[ "$(parts parts1)" = "2 3 4 5 6 7 8 9 10 11 12 13 14 15" ]'
check "plug: On/Off Plug-in Unit + Bridged Node" 'clean devtypes | grep "DeviceType: 266" >/dev/null && clean devtypes | grep "DeviceType: 19" >/dev/null'
check "NodeLabel Plug" 'clean label | grep "NodeLabel: Plug" >/dev/null'
check "UniqueID of 32 characters" 'clean uniqueid | grep -E "UniqueID: [0-9a-f]{32}$" >/dev/null'
check "Reachable TRUE" 'clean reachable | grep "Reachable: TRUE" >/dev/null'
check "toggle SUCCESS" 'grep -q "Received Command Response Status for Endpoint=2 .* Status=0x0" "$OUT/toggle.log"'
check "OnOff TRUE after toggle" 'clean onoff | grep "OnOff: TRUE" >/dev/null'
check "temperature 2150" 'clean temp | grep "MeasuredValue: 2150" >/dev/null'
check "humidity 4500" 'clean hum | grep "MeasuredValue: 4500" >/dev/null'
check "Reachable FALSE after the report" 'clean unreachable | grep "Reachable: FALSE" >/dev/null'
check "ReachableChanged event" 'clean reachevent | grep "ReachableNewValue: FALSE" >/dev/null'
check "toggle of an unreachable plug: FAILURE" 'clean toggle-unreachable | grep "Received Command Response Status for Endpoint=2 .* Status=0x1$" >/dev/null'
check "subscriptions established" '[ "$(clean subscribe | grep -c "Subscription established")" -ge 2 ]'
seq=$(clean subscribe | grep -oE "PartsList: [0-9]+ entries" | awk '{print $2}' | tr '\n' ' ')
echo "== Aggregator PartsList sizes reported: $seq"
check "PartsList 14, 15 (extra added), 14 (removed)" '[[ "$seq" == *"14 15 14"* ]]'
check "NodeLabel of extra, then renamed" 'clean subscribe | grep "NodeLabel: Extra plug" >/dev/null && clean subscribe | grep "NodeLabel: Garage socket" >/dev/null'
check "endpoint 16 gone after Remove" 'clean extra | grep -iE "UNSUPPORTED_ENDPOINT|0x7f" >/dev/null'
check "after restart: Aggregator PartsList 2..15" '[ "$(parts parts1-2)" = "2 3 4 5 6 7 8 9 10 11 12 13 14 15" ]'
check "after restart: button on endpoint 9" 'clean label-2 | grep "NodeLabel: Button" >/dev/null'
total=20
if [ "$ok" = "$total" ]; then
  echo "PASS ($ok/$total)"
else
  echo "FAIL ($ok/$total): see $OUT/*.log"
  exit 1
fi

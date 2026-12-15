#!/usr/bin/env bash
# Manual multi-admin check (not in CI): chip-tool (fabric A) commissions cmd/loom-dut -light,
# opens an enhanced commissioning window, and Home Assistant's python-matter-server joins
# as fabric B through its WebSocket API (ws.py). Both admins then control and observe the
# light, the DUT restarts, A removes B, and A opens a basic window for B to join again.
#
#   contract/m2-ha/run.sh
#
# Port 5542 and discriminator 3842 keep it apart from other DUTs on the Docker VM.
# Environment: M2_IMAGE (chip-tool, default: the image contract/cert pins),
# MS_IMAGE (python-matter-server), MS_PORT (its WebSocket port, default 5582),
# DUT_FLAGS (more loom-dut flags, e.g. "-delay 1s" for slow light callbacks).
# Logs: out/m2-ha/. Exits 1 unless all checks pass.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M2_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
MS_IMAGE=${MS_IMAGE:-ghcr.io/home-assistant-libs/python-matter-server:stable}
MS_PORT=${MS_PORT:-5582}
NODE=0x12344321
PORT=5542
DISC=3842
OUT=$ROOT/out/m2-ha
CT=loom-m2ha-ct-$$
MS=loom-m2ha-ms-$$
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT/creds"
rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut) || exit 2
# CHIP's test PAA; a fresh .version stops matter-server fetching the DCL roots (offline, deterministic).
cp "$ROOT"/third_party/connectedhomeip/credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.* "$OUT/creds/"
echo 1 > "$OUT/creds/.version"

cleanup() {
  docker logs "$MS" > "$OUT/matter-server.log" 2>&1 || true
  docker rm -f "$CT" "$MS" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Host networking as contract/m1: Matter DNS-SD is IPv6 and bridged eth0 has none on Docker Desktop.
docker run -d --rm --name "$CT" --platform linux/arm64 --network host -v "$OUT:/out" --entrypoint bash "$IMAGE" -c \
  'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits; sleep infinity' >/dev/null
docker run -d --rm --name "$MS" --network host -v "$OUT/creds:/creds" -v "$ROOT/contract/m2-ha:/contract:ro" "$MS_IMAGE" \
  --storage-path /data --paa-root-cert-dir /creds --port "$MS_PORT" --log-level info >/dev/null

ct() { local log=$1; shift; docker exec "$CT" timeout 120 /root/apps/chip-tool "$@" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$OUT/$log.log"; }
ws() { docker exec "$MS" python3 /contract/ws.py "ws://127.0.0.1:$MS_PORT/ws" "$@"; }
dut() { docker exec -d "$CT" sh -c "/out/loom-dut -light ${DUT_FLAGS:-} -listen '[::]:$PORT' -discriminator $DISC -store /tmp/dut > /out/dut-$1.log 2>&1"; }
# waitfor SECONDS FILE-or-container PATTERN: polls a log until the pattern shows up.
waitfor() {
  local end=$((SECONDS + $1))
  while [ $SECONDS -lt $end ]; do
    if [ -f "$2" ]; then grep -qE "$3" "$2" && return 0; else docker logs "$2" 2>&1 | grep -qE "$3" && return 0; fi
    sleep 1
  done
  return 1
}
pass=0 total=0 report=""
check() { # check NAME COMMAND...
  total=$((total + 1))
  if "${@:2}" >/dev/null 2>&1; then pass=$((pass + 1)); report+="PASS $1"$'\n'; else report+="FAIL $1"$'\n'; fi
}
has() { grep -qE "$2" "$OUT/$1.log"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

waitfor 60 "$MS" "Matter Server successfully initialized" || echo "run.sh: matter-server did not start" >&2
dut 1
waitfor 10 "$OUT/dut-1.log" "listening on" || true

# 1. Fabric A.
ct pairing pairing onnetwork-long $NODE 20202021 $DISC
check "1 chip-tool commissions the DUT (fabric A)" has pairing "Device commissioning completed with success"

# 2. Enhanced window with a fresh verifier.
ct ocw pairing open-commissioning-window $NODE 1 300 1000 $DISC
# The QR code, not the manual one: a manual code carries only 4 bits of the discriminator, so it
# also matches other DUTs on the VM (3840) and matter-server may commission the wrong device.
code=$(grep -oE "SetupQRCode: \[MT:[^]]+\]" "$OUT/ocw.log" | sed 's/.*\[//; s/\]//' | tail -1)
check "2 OpenCommissioningWindow (enhanced) gives a setup code" test -n "$code"
ct window-status administratorcommissioning read window-status $NODE 0
check "2 WindowStatus is EnhancedWindowOpen (1)" has window-status "WindowStatus: 1"

# 3. Fabric B: python-matter-server commissions with the new code.
ws commission "${code:-none}" > "$OUT/ms-commission.log" 2>&1
B=$(json 'd["result"]["node_id"]' < "$OUT/ms-commission.log" 2>/dev/null)
check "3 matter-server commission_with_code (fabric B)" test -n "$B"
check "3 the DUT logs fabric 2 commissioned" grep -q "commissioned: fabric 2," "$OUT/dut-1.log"
B=${B:-1}

# 4. Both admins.
ct fabrics operationalcredentials read fabrics $NODE 0 --fabric-filtered 0
check "4 Fabrics lists 2 entries" has fabrics "Fabrics: 2 entries"
ws node "$B" > "$OUT/ms-node.log" 2>&1
BIDX=$(json 'd["result"]["fabrics"][0]["254"]' < "$OUT/ms-node.log" 2>/dev/null)
ws command "$B" 1 6 Toggle > "$OUT/ms-toggle.log" 2>&1
ws command "$B" 1 8 MoveToLevelWithOnOff '{"level":100,"transitionTime":0,"optionsMask":0,"optionsOverride":0}' > "$OUT/ms-level.log" 2>&1
check "4 matter-server Toggle and MoveToLevelWithOnOff succeed" bash -c "! grep -q error_code '$OUT/ms-toggle.log' '$OUT/ms-level.log' && grep -q result '$OUT/ms-level.log'"
sleep 1
ct onoff-1 onoff read on-off $NODE 1
ct level-1 levelcontrol read current-level $NODE 1
check "4 chip-tool reads OnOff TRUE, CurrentLevel 100" bash -c "grep -q 'OnOff: TRUE' '$OUT/onoff-1.log' && grep -q 'CurrentLevel: 100' '$OUT/level-1.log'"
ws listen 10 > "$OUT/ms-listen-1.log" 2>&1 &
sleep 2
ct toggle-1 onoff toggle $NODE 1
wait
check "4 chip-tool Toggle reaches matter-server's subscription (1/6/0 false)" has ms-listen-1 '"1/6/0", false'

# 5. Restart: matter-server sees ShutDown, resubscribes over CASE (resumption).
docker exec "$CT" pkill -INT -f /out/loom-dut
waitfor 10 "$OUT/dut-1.log" "stopped" || true
dut 2
check "5 matter-server marks the node unavailable on ShutDown" waitfor 10 "$MS" "Marked node as unavailable"
check "5 matter-server resubscribes after the restart" waitfor 60 "$MS" "Re-Subscription succeeded"
check "5 fabric B's CASE after the restart is resumed" grep -qE "CASE established: fabric $BIDX, .* resumed true" "$OUT/dut-2.log"
ws listen 10 > "$OUT/ms-listen-2.log" 2>&1 &
sleep 2
ct toggle-2 onoff toggle $NODE 1
wait
check "5 after the restart chip-tool Toggle reaches matter-server (1/6/0 true)" has ms-listen-2 '"1/6/0", true'
ws command "$B" 1 8 MoveToLevelWithOnOff '{"level":50,"transitionTime":0,"optionsMask":0,"optionsOverride":0}' > "$OUT/ms-level-2.log" 2>&1
ct level-2 levelcontrol read current-level $NODE 1
check "5 after the restart matter-server sets level 50, chip-tool reads it" has level-2 "CurrentLevel: 50"

# 6. A removes B.
ct remove operationalcredentials remove-fabric "${BIDX:-2}" $NODE 0
check "6 RemoveFabric of B answers NOCResponse OK" bash -c "grep -q 'statusCode: 0' '$OUT/remove.log' && grep -q 'fabricIndex: ${BIDX:-2}' '$OUT/remove.log'"
ct count-1 operationalcredentials read commissioned-fabrics $NODE 0
check "6 CommissionedFabrics 1" has count-1 "CommissionedFabrics: 1"
ws command "$B" 1 6 Toggle > "$OUT/ms-toggle-removed.log" 2>&1
check "6 matter-server's command fails (B gone)" has ms-toggle-removed error_code
ct toggle-3 onoff toggle $NODE 1
check "6 chip-tool still works" has toggle-3 "Status=0x0"

# 7. Basic window (the DUT's own passcode) and B joins again.
ct obcw administratorcommissioning open-basic-commissioning-window 180 $NODE 0 --timedInteractionTimeoutMs 5000
check "7 OpenBasicCommissioningWindow succeeds" has obcw "Command=0x0000_0001 Status=0x0"
ct window-status-2 administratorcommissioning read window-status $NODE 0
check "7 WindowStatus is BasicWindowOpen (2)" has window-status-2 "WindowStatus: 2"
qr=$(sed -n 's/^QR code: *//p' "$OUT/dut-1.log")
ws commission "$qr" > "$OUT/ms-commission-2.log" 2>&1
B2=$(json 'd["result"]["node_id"]' < "$OUT/ms-commission-2.log" 2>/dev/null)
check "7 matter-server commissions through the basic window" test -n "$B2"
check "7 the DUT (not another device) took the new fabric" grep -q "commissioned: fabric 3," "$OUT/dut-2.log"
ct fabrics-2 operationalcredentials read fabrics $NODE 0 --fabric-filtered 0
check "7 Fabrics lists 2 entries again" has fabrics-2 "Fabrics: 2 entries"
ws command "${B2:-2}" 1 6 Toggle > "$OUT/ms-toggle-3.log" 2>&1
check "7 the new fabric's Toggle succeeds" bash -c "grep -q '\"result\": null' '$OUT/ms-toggle-3.log'"

docker exec "$CT" pkill -INT -f /out/loom-dut || true
echo "== QR codes: enhanced $code, basic $qr; matter-server nodes $B (fabric index ${BIDX:-?}), ${B2:-?}"
echo "== fabrics (chip-tool, unfiltered)"; grep -E "NodeID|FabricIndex" "$OUT/fabrics.log" || true
echo "== matter-server events"; cat "$OUT/ms-listen-1.log" "$OUT/ms-listen-2.log"
echo "== matter-server reconnect"; docker logs "$MS" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E "Marked node|Forcing|Subscription failed|Re-Subscription|report interval" || true
echo "== DUT CASE sessions after the restart"; grep "CASE established" "$OUT/dut-2.log" | head -4 || true
printf '%s' "$report"
if [ "$pass" = "$total" ]; then
  echo "PASS ($pass/$total): chip-tool and python-matter-server both administer the light; B rejoined through a basic window"
else
  echo "FAIL ($pass/$total): see $OUT/*.log"
  exit 1
fi

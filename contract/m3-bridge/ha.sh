#!/usr/bin/env bash
# Manual check (not in CI): Home Assistant's python-matter-server administers cmd/loom-dut -bridge
# as a second fabric and sees the bridged devices, a command and a device added at runtime.
#
#   contract/m3-bridge/ha.sh
#
# chip-tool (fabric A) commissions the DUT and opens an enhanced window; matter-server (fabric B)
# commissions with its QR code. Checks: matter-server's node has the Aggregator's PartsList 2..9,
# NodeLabels and the temperature; its Toggle of the plug is read back by chip-tool; when the DUT
# adds "extra" (SIGUSR2) matter-server reports the new PartsList and the new endpoint's NodeLabel.
# UDP 5546, discriminator 1546. Environment: M3_IMAGE, MS_IMAGE, MS_PORT (default 5583). Logs: out/m3-ha/.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M3_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
MS_IMAGE=${MS_IMAGE:-ghcr.io/home-assistant-libs/python-matter-server:stable}
MS_PORT=${MS_PORT:-5583}
NODE=0x12344321 PORT=5546 DISC=1546
OUT=$ROOT/out/m3-ha
CT=loom-m3ha-ct-$$ MS=loom-m3ha-ms-$$
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "ha.sh: docker is not reachable" >&2; exit 2; }
mkdir -p "$OUT/creds" && rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut) || exit 2
cp "$ROOT"/third_party/connectedhomeip/credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.* "$OUT/creds/"
echo 1 > "$OUT/creds/.version"
cleanup() { docker logs "$MS" > "$OUT/matter-server.log" 2>&1 || true; docker rm -f "$CT" "$MS" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --rm --name "$CT" --platform linux/arm64 --network host -v "$OUT:/out" --entrypoint bash "$IMAGE" -c \
  'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits; sleep infinity' >/dev/null
docker run -d --rm --name "$MS" --network host -v "$OUT/creds:/creds" -v "$ROOT/contract/m2-ha:/contract:ro" "$MS_IMAGE" \
  --storage-path /data --paa-root-cert-dir /creds --port "$MS_PORT" --log-level info >/dev/null

ct() { local log=$1; shift; docker exec "$CT" timeout 120 /root/apps/chip-tool "$@" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$OUT/$log.log"; }
ws() { docker exec "$MS" python3 /contract/ws.py "ws://127.0.0.1:$MS_PORT/ws" "$@"; }
waitfor() { local end=$((SECONDS + $1)); while [ $SECONDS -lt $end ]; do docker logs "$2" 2>&1 | grep -qE "$3" && return 0; sleep 1; done; return 1; }
pass=0 total=0 report=""
check() { total=$((total + 1)); if "${@:2}" >/dev/null 2>&1; then pass=$((pass + 1)); report+="PASS $1"$'\n'; else report+="FAIL $1"$'\n'; fi; }
py() { python3 -c "import json,sys; d=json.load(open('$OUT/$1.log'))['result']; print($2)"; }

waitfor 60 "$MS" "Matter Server successfully initialized" || echo "ha.sh: matter-server did not start" >&2
docker exec -d "$CT" sh -c "/out/loom-dut -bridge -listen '[::]:$PORT' -discriminator $DISC -store /tmp/dut > /out/dut.log 2>&1"
sleep 2
ct pairing pairing onnetwork-long $NODE 20202021 $DISC
check "chip-tool commissions the bridge (fabric A)" grep -q "Device commissioning completed with success" "$OUT/pairing.log"
ct ocw pairing open-commissioning-window $NODE 1 300 1000 $DISC
code=$(grep -oE "SetupQRCode: \[MT:[^]]+\]" "$OUT/ocw.log" | sed 's/.*\[//; s/\]//' | tail -1)
ws commission "${code:-none}" > "$OUT/ms-commission.log" 2>&1
B=$(python3 -c "import json; print(json.load(open('$OUT/ms-commission.log'))['result']['node_id'])" 2>/dev/null)
check "matter-server commissions the bridge (fabric B)" test -n "$B"
B=${B:-1}
ws attrs "$B" > "$OUT/ms-attrs.log" 2>&1
check "matter-server: Aggregator PartsList 2..15" bash -c "[ \"\$(python3 -c \"import json; print(json.load(open('$OUT/ms-attrs.log'))['result']['1/29/3'])\")\" = '[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]' ]"
check "matter-server: NodeLabels of the bridged devices" bash -c "python3 -c \"import json; a=json.load(open('$OUT/ms-attrs.log'))['result']; assert [a[f'{e}/57/5'] for e in range(2,16)]==['Plug','Light','Dimmer','Temperature','Humidity','Window','Motion','Button','Shutter','Thermostat','Fan','Color light','Air conditioner','Light sensor']\""
check "matter-server: temperature 2150, Bridged Node on the plug" bash -c "python3 -c \"import json; a=json.load(open('$OUT/ms-attrs.log'))['result']; assert a['5/1026/0']==2150 and any(d['0']==19 for d in a['2/29/0'])\""
ws command "$B" 2 6 Toggle > "$OUT/ms-toggle.log" 2>&1
ct onoff onoff read on-off $NODE 2
check "matter-server Toggle of the plug, chip-tool reads OnOff TRUE" grep -q "OnOff: TRUE" "$OUT/onoff.log"
ws listen 15 > "$OUT/ms-listen.log" 2>&1 &
sleep 3
docker exec "$CT" pkill -USR2 -f /out/loom-dut
wait
check "matter-server: PartsList with endpoint 16 after a runtime add" grep -qE '"1/29/3", \[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16\]' "$OUT/ms-listen.log"
ws attrs "$B" > "$OUT/ms-attrs-2.log" 2>&1
check "matter-server: the new device's NodeLabel" bash -c "python3 -c \"import json; a=json.load(open('$OUT/ms-attrs-2.log'))['result']; assert a.get('16/57/5')=='Extra plug'\""

echo "== matter-server events after the add"; head -c 3000 "$OUT/ms-listen.log"; echo
printf '%s' "$report"
if [ "$pass" = "$total" ]; then echo "PASS ($pass/$total)"; else echo "FAIL ($pass/$total): see $OUT/*.log"; exit 1; fi

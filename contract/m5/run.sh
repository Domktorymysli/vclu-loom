#!/usr/bin/env bash
# Manual M5 check (not in CI): our controller (cmd/loom, each run a new process over one store)
# against connectedhomeip's apps and our own bridge, in one host-networked container.
#
#   contract/m5/run.sh            # parts a b c
#   M5_PARTS="a" contract/m5/run.sh
#
# a: chip-lighting-app (UDP 5551, discriminator 1551): commission by QR code, Basic Information,
#    toggle, subscribe and see the change, a new controller process resumes CASE and resubscribes;
#    then the device restarts under a live subscription.
# b: loom-dut -bridge (UDP 5553, discriminator 1553): commission with the manual code at a given
#    address (no commissionable discovery, as a phone hands a node over), PartsList, a bridged
#    plug, a wall toggle (SIGUSR1) seen by a subscription.
# c: chip-all-clusters-app (UDP 5554, discriminator 1554): chip-tool commissions it and opens a
#    window, our controller joins as second admin; our controller opens a window and chip-tool
#    (another fabric) joins; RemoveFabric of ours keeps the others.
# d: loom-dut -light (UDP 5557, discriminator 1557): our controller commissions it and opens a
#    window, Home Assistant's python-matter-server (own container, WebSocket 5587) joins and
#    toggles; our controller reads the change.
# Ports 5551-5557, 5587 and discriminators 155x keep it apart from other DUTs on the Docker VM.
# Environment: M5_IMAGE (default: the image contract/cert pins), MS_IMAGE (python-matter-server).
# Logs: out/m5/.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M5_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
PARTS=${M5_PARTS:-a b c d}
MS_IMAGE=${MS_IMAGE:-ghcr.io/home-assistant-libs/python-matter-server:stable}
MS=loom-m5-ms-$$
OUT=$ROOT/out/m5
CT=loom-m5-ct-$$
PASSCODE=20231551
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom" ./cmd/loom && \
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut) || exit 2

cleanup() {
  docker logs "$MS" > "$OUT/matter-server.log" 2>&1 || true
  docker rm -f "$CT" "$MS" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Host networking as contract/m1: Matter DNS-SD is IPv6 and bridged eth0 has none on Docker Desktop.
docker run -d --rm --name "$CT" --platform linux/arm64 --network host -v "$OUT:/out" --entrypoint bash "$IMAGE" -c \
  'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits; sleep infinity' >/dev/null

# loom LOG ARGS...: one controller run over the store of the part (STORE).
loom() { local log=$1; shift; docker exec "$CT" /out/loom -store "/tmp/$STORE" -test-devices -v "$@" > "$OUT/$log.log" 2>&1; }
ct() { local log=$1; shift; docker exec "$CT" timeout 120 /root/apps/chip-tool "$@" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$OUT/$log.log"; }
waitfor() { # waitfor SECONDS FILE PATTERN
  local end=$((SECONDS + $1))
  while [ $SECONDS -lt $end ]; do grep -qE "$3" "$2" 2>/dev/null && return 0; sleep 1; done
  return 1
}
pass=0 total=0 report=""
check() { # check NAME COMMAND...
  total=$((total + 1))
  if "${@:2}" >/dev/null 2>&1; then pass=$((pass + 1)); report+="PASS $1"$'\n'; else report+="FAIL $1"$'\n'; fi
}
has() { grep -qE "$2" "$OUT/$1.log"; }
count() { grep -cE "$2" "$OUT/$1.log" 2>/dev/null || echo 0; }
nodeof() { sed -n 's/^commissioned node \([0-9A-F]*\).*/\1/p' "$OUT/$1.log" | head -1; }
qrof() { grep -oE "MT:[A-Z0-9.-]+" "$OUT/$1.log" | head -1; }

if [[ " $PARTS " == *" a "* ]]; then
  STORE=m5-a
  app() { docker exec -d "$CT" sh -c "/root/apps/chip-lighting-app --discriminator 1551 --passcode $PASSCODE --secured-device-port 5551 --unsecured-commissioner-port 5552 --KVS /tmp/m5-light.kvs > /out/light-$1.log 2>&1"; }
  app 1
  waitfor 20 "$OUT/light-1.log" "SetupQRCode" || true
  sleep 2
  qr=$(grep -oE "SetupQRCode: \[MT:[^]]+\]" "$OUT/light-1.log" | sed 's/.*\[//; s/\]//' | head -1)
  check "a1 chip-lighting-app prints its QR code" test -n "$qr"
  loom a-commission commission "${qr:-none}" -label lamp
  A=$(nodeof a-commission)
  check "a2 commission chip-lighting-app by QR code (discovery, PASE, attestation, NOC, CASE)" test -n "$A"
  A=${A:-0}
  loom a-basic basic "$A"
  check "a3 Basic Information over CASE" has a-basic 'VendorID 0xFFF1'
  loom a-toggle toggle "$A" 1
  loom a-read read "$A" 1 6 0
  check "a4 toggle, OnOff reads true" bash -c "grep -q 'toggle 1: SUCCESS' '$OUT/a-toggle.log' && grep -qi '= true' '$OUT/a-read.log'"
  check "a4 the second run resumed CASE (Sigma2_Resume)" has a-read 'resumed true'
  loom a-sub subscribe "$A" 1 6 0 -for 6s -max 5 -then "toggle 1"
  check "a5 subscribe: priming report, then the toggle reported" bash -c "grep -q 'established' '$OUT/a-sub.log' && [ \$(grep -c '^report: ' '$OUT/a-sub.log') -ge 2 ] && grep '^report: ' '$OUT/a-sub.log' | tail -1 | grep -qi 'false'"
  loom a-sub2 subscribe "$A" 1 6 0 -for 6s -max 5 -then "on 1"
  check "a6 new controller process: CASE resumed, resubscribed, change seen" bash -c "grep -q 'resumed true' '$OUT/a-sub2.log' && grep -q 'established' '$OUT/a-sub2.log' && grep '^report: ' '$OUT/a-sub2.log' | tail -1 | grep -qi 'true'"
  # The device restarts under a live subscription: liveness lapses, the controller resubscribes.
  docker exec -d "$CT" sh -c "/out/loom -store /tmp/$STORE -test-devices -v subscribe $A 1 6 0 -for 70s -max 5 > /out/a-sub3.log 2>&1"
  sleep 4
  docker exec "$CT" pkill -f chip-lighting-app
  sleep 2
  app 2
  waitfor 60 "$OUT/a-sub3.log" "subscription lost" || true
  waitfor 60 "$OUT/a-sub3.log" "established.*\$" && sleep 1
  check "a7 device restart: subscription lost, then established again" bash -c "[ \$(grep -c 'established' '$OUT/a-sub3.log') -ge 2 ] && grep -q 'subscription lost' '$OUT/a-sub3.log'"
  docker exec "$CT" pkill -f "loom -store /tmp/$STORE" || true
  docker exec "$CT" pkill -f chip-lighting-app || true
fi

if [[ " $PARTS " == *" b "* ]]; then
  STORE=m5-b
  docker exec -d "$CT" sh -c "/out/loom-dut -bridge -listen '[::]:5553' -discriminator 1553 -store /tmp/m5-dut > /out/bridge.log 2>&1"
  waitfor 10 "$OUT/bridge.log" "listening on" || true
  manual=$(sed -n 's/^Manual code: *//p' "$OUT/bridge.log")
  loom b-commission commission "${manual:-none}" -address '[::1]:5553'
  B=$(nodeof b-commission)
  check "b1 commission loom-dut -bridge by manual code and address" test -n "$B"
  B=${B:-0}
  loom b-parts read "$B" 1 0x1D 3
  check "b2 Aggregator PartsList lists the bridged endpoints" has b-parts '0x001D/0x0003 = .*2.*9'
  loom b-label read "$B" 2 0x39 5
  check "b3 Bridged Device Basic Information NodeLabel of plug-1" has b-label '"Plug"'
  docker exec -d "$CT" sh -c "/out/loom -store /tmp/$STORE -test-devices -v subscribe $B 2 6 0 -for 8s -max 5 > /out/b-sub.log 2>&1"
  sleep 3
  docker exec "$CT" pkill -USR1 -f "loom-dut -bridge"
  sleep 6
  check "b4 a wall toggle (SIGUSR1) reaches the subscription" bash -c "[ \$(grep -c '^report: ' '$OUT/b-sub.log') -ge 2 ]"
  loom b-toggle toggle "$B" 2
  check "b5 toggle a bridged plug" has b-toggle 'toggle 2: SUCCESS'
  docker exec "$CT" pkill -INT -f "loom-dut -bridge" || true
fi

if [[ " $PARTS " == *" c "* ]]; then
  STORE=m5-c
  docker exec -d "$CT" sh -c "/root/apps/chip-all-clusters-app --discriminator 1554 --passcode $PASSCODE --secured-device-port 5554 --unsecured-commissioner-port 5555 --KVS /tmp/m5-all.kvs > /out/all.log 2>&1"
  waitfor 20 "$OUT/all.log" "SetupQRCode" || true
  sleep 2
  ct c-pair pairing onnetwork-long 0x5554 $PASSCODE 1554
  check "c1 chip-tool commissions chip-all-clusters-app (fabric A)" has c-pair "Device commissioning completed with success"
  ct c-ocw pairing open-commissioning-window 0x5554 1 300 1000 1554
  qr=$(grep -oE "SetupQRCode: \[MT:[^]]+\]" "$OUT/c-ocw.log" | sed 's/.*\[//; s/\]//' | tail -1)
  check "c2 chip-tool opens an enhanced window" test -n "$qr"
  loom c-commission commission "${qr:-none}"
  C=$(nodeof c-commission)
  check "c3 our controller joins as second admin (fabric index 2)" has c-commission "fabric index 2"
  C=${C:-0}
  loom c-on on "$C" 1
  ct c-read onoff read on-off 0x5554 1
  check "c4 our On is read by chip-tool" bash -c "grep -q 'on 1: SUCCESS' '$OUT/c-on.log' && grep -q 'OnOff: TRUE' '$OUT/c-read.log'"
  loom c-ocw open-window "$C"
  qr2=$(sed -n 's/^window open for .*QR \(MT:[^ ]*\) .*/\1/p' "$OUT/c-ocw.log")
  check "c5 our controller opens an enhanced window" test -n "$qr2"
  ct c-pair2 pairing code 0x5556 "${qr2:-none}" --commissioner-name beta
  check "c6 chip-tool (another fabric) joins through our window" has c-pair2 "Device commissioning completed with success"
  ct c-fabrics operationalcredentials read fabrics 0x5554 0 --fabric-filtered 0
  check "c7 the node has three fabrics" has c-fabrics "Fabrics: 3 entries"
  ct c-toggle onoff toggle 0x5556 1 --commissioner-name beta
  loom c-read2 read "$C" 1 6 0
  check "c8 the third admin's toggle is read by ours" bash -c "grep -q 'Status=0x0' '$OUT/c-toggle.log' && grep -qi '= false' '$OUT/c-read2.log'"
  loom c-remove remove "$C"
  ct c-count operationalcredentials read commissioned-fabrics 0x5554 0
  check "c9 RemoveFabric of ours leaves two" bash -c "grep -q 'removed node' '$OUT/c-remove.log' && grep -q 'CommissionedFabrics: 2' '$OUT/c-count.log'"
  loom c-nodes nodes
  check "c10 our registry forgot it" bash -c "! grep -q 'node $C' '$OUT/c-nodes.log'"
  docker exec "$CT" pkill -f chip-all-clusters-app || true
fi

if [[ " $PARTS " == *" d "* ]]; then
  STORE=m5-d
  mkdir -p "$OUT/creds"
  cp "$ROOT"/third_party/connectedhomeip/credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.* "$OUT/creds/"
  echo 1 > "$OUT/creds/.version" # no DCL fetch: offline and deterministic
  docker run -d --rm --name "$MS" --network host -v "$OUT/creds:/creds" -v "$ROOT/contract/m2-ha:/contract:ro" "$MS_IMAGE" \
    --storage-path /data --paa-root-cert-dir /creds --port 5587 --log-level info >/dev/null
  docker exec -d "$CT" sh -c "/out/loom-dut -light -listen '[::]:5557' -discriminator 1557 -store /tmp/m5-light-dut > /out/light-dut.log 2>&1"
  waitfor 10 "$OUT/light-dut.log" "listening on" || true
  qr=$(sed -n 's/^QR code: *//p' "$OUT/light-dut.log")
  loom d-commission commission "${qr:-none}"
  D=$(nodeof d-commission)
  check "d1 our controller commissions loom-dut -light" test -n "$D"
  D=${D:-0}
  loom d-ocw open-window "$D"
  qr2=$(sed -n 's/^window open for .*QR \(MT:[^ ]*\) .*/\1/p' "$OUT/d-ocw.log")
  check "d2 our controller opens an enhanced window" test -n "$qr2"
  for _ in $(seq 60); do docker logs "$MS" 2>&1 | grep -q "Matter Server successfully initialized" && break; sleep 1; done
  docker exec "$MS" python3 /contract/ws.py ws://127.0.0.1:5587/ws commission "${qr2:-none}" > "$OUT/d-ms-commission.log" 2>&1
  M=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["node_id"])' < "$OUT/d-ms-commission.log" 2>/dev/null)
  check "d3 python-matter-server joins through our window" test -n "$M"
  docker exec "$MS" python3 /contract/ws.py ws://127.0.0.1:5587/ws command "${M:-1}" 1 6 On > "$OUT/d-ms-on.log" 2>&1
  loom d-read read "$D" 1 6 0
  check "d4 matter-server's On is read by our controller" bash -c "! grep -q error_code '$OUT/d-ms-on.log' && grep -qi '= true' '$OUT/d-read.log'"
  loom d-fabrics read "$D" 0 0x3E 3
  check "d5 the light has two fabrics" has d-fabrics '0x003E/0x0003 = .*2'
  docker exec "$CT" pkill -INT -f "loom-dut -light" || true
fi

printf '%s' "$report"
if [ "$pass" = "$total" ]; then
  echo "PASS ($pass/$total)"
else
  echo "FAIL ($pass/$total): see $OUT/*.log"
  exit 1
fi

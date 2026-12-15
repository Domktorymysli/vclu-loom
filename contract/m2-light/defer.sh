#!/usr/bin/env bash
# Manual check of deferred command responses (not in CI): chip-tool commands cmd/loom-dut -light
# whose callbacks are slow (-delay), fail (-fail-onoff, -fail-level) or hang past the server
# deadline, and must get SUCCESS after the delay, FAILURE with the value reverted, or TIMEOUT.
#
#   contract/m2-light/defer.sh
#
# Port 5543 and discriminator 1543 keep it apart from other DUTs on the Docker VM; pairing uses
# the QR code (a manual code carries only 4 bits of the discriminator).
# Environment: M2_IMAGE (default: the image contract/cert pins). Logs: out/m2-defer/.
set -uo pipefail
export LC_ALL=C

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${M2_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
NODE=0x12344321
PORT=5543
DISC=1543
OUT=$ROOT/out/m2-defer
CT=loom-m2defer-$$
[ -n "$IMAGE" ] || { echo "defer.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "defer.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/*.log
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut) || exit 2
trap 'docker rm -f "$CT" >/dev/null 2>&1 || true' EXIT

# Host networking as contract/m1: Matter DNS-SD is IPv6 and bridged eth0 has none on Docker Desktop.
docker run -d --rm --name "$CT" --platform linux/arm64 --network host -v "$OUT:/out" --entrypoint bash "$IMAGE" -c \
  'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits; sleep infinity' >/dev/null

ct() { local log=$1; shift; docker exec "$CT" timeout 60 /root/apps/chip-tool "$@" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$OUT/$log.log"; }
# dut N FLAGS: (re)starts the DUT over the same state directory.
dut() {
  local n=$1; shift
  docker exec "$CT" sh -c "pkill -INT -f /out/loom-dut; sleep 1" || true
  docker exec -d "$CT" sh -c "/out/loom-dut -light -listen '[::]:$PORT' -discriminator $DISC -store /tmp/dut $* > /out/dut-$n.log 2>&1"
  for _ in $(seq 20); do grep -q "listening on" "$OUT/dut-$n.log" 2>/dev/null && break; sleep 0.5; done
  sleep 1
}
pass=0 total=0 report=""
check() { # check NAME COMMAND...
  total=$((total + 1))
  if "${@:2}" >/dev/null 2>&1; then pass=$((pass + 1)); report+="PASS $1"$'\n'; else report+="FAIL $1"$'\n'; fi
}
has() { grep -qE "$2" "$OUT/$1.log"; }
st() { grep -oE "Received Command Response Status for Endpoint=1 .* Status=0x[0-9a-f]+" "$OUT/$1.log" | grep -oE "Status=0x[0-9a-f]+$" | tail -1; }
# elapsed LOG: seconds from chip-tool sending the command to the response, from its log timestamps.
elapsed() {
  awk -F'[][]' '/Sending cluster .* command/ && !s {s=$2} /Received Command Response Status/ {r=$2} END {printf "%.2f", r-s}' "$OUT/$1.log"
}
between() { awk -v v="$1" -v lo="$2" -v hi="$3" 'BEGIN {exit !(v >= lo && v < hi)}'; }
# retx LOG: MRP retransmissions chip-tool made (ReliableMessageMgr.cpp:224; not the "scheduled" line).
retx() { grep -cE "Msg Retransmission to [0-9]+:[0-9A-F]+ *$" "$OUT/$1.log" || true; }

# 1. Slow callbacks (1 s each): SUCCESS after them, the request acked at once (no retransmission).
# On and Off drive up to three calls (the level coupling sends MinLevel, then the level; the
# first call starts at once, so it is not coalesced), so they take 2-3 s.
dut 1 -delay 1s
qr=$(grep -oE "MT:[0-9A-Z.-]+" "$OUT/dut-1.log" | head -1)
ct pairing pairing code $NODE "$qr"
check "1 chip-tool commissions the DUT with its QR code" has pairing "Device commissioning completed with success"
ct on-slow onoff on $NODE 1
check "1 On with 1 s callbacks: SUCCESS" test "$(st on-slow)" = "Status=0x0"
check "1 the response came after the callbacks (On and the level coupling: 2-3.5 s)" between "$(elapsed on-slow)" 2 3.5
check "1 chip-tool retransmitted nothing" test "$(retx on-slow)" = 0
ct level-slow levelcontrol move-to-level 77 0 0 0 $NODE 1 --timedInteractionTimeoutMs 500
check "1 timed MoveToLevel with a 1 s callback: SUCCESS" test "$(st level-slow)" = "Status=0x0"
check "1 ... after 1-1.5 s" between "$(elapsed level-slow)" 1 1.5
ct off-slow onoff off $NODE 1
check "1 Off with 1 s callbacks: SUCCESS after 2-3.5 s" bash -c "[ '$(st off-slow)' = Status=0x0 ] && awk 'BEGIN {exit !($(elapsed off-slow) >= 2 && $(elapsed off-slow) < 3.5)}'"

# 2. Failing callbacks: FAILURE and the value reverted; a subscriber sees the revert.
dut 2 -fail-onoff -fail-level
docker exec "$CT" sh -c "mkdir -p /tmp/second && cp /tmp/chip_* /tmp/second/"
docker exec "$CT" bash -c "( echo 'onoff subscribe on-off 0 30 $NODE 1'; sleep 10; echo quit ) |
  timeout 30 /root/apps/chip-tool interactive start --storage-directory /tmp/second > /out/subscribe.log 2>&1" &
sub=$!
sleep 4
ct on-fail onoff on $NODE 1
check "2 On with a failing callback: FAILURE (0x1)" test "$(st on-fail)" = "Status=0x1"
ct onoff-2 onoff read on-off $NODE 1
check "2 OnOff reverted to FALSE" has onoff-2 "OnOff: FALSE"
ct level-fail levelcontrol move-to-level-with-on-off 200 0 0 0 $NODE 1
check "2 MoveToLevelWithOnOff with failing callbacks: FAILURE (0x1)" test "$(st level-fail)" = "Status=0x1"
ct level-2 levelcontrol read current-level $NODE 1
check "2 CurrentLevel reverted to 77" has level-2 "CurrentLevel: 77"
wait $sub
seq=$(sed 's/\x1b\[[0-9;]*m//g' "$OUT/subscribe.log" | grep -oE "\[TOO\]   OnOff: (TRUE|FALSE)" | awk '{print $3}' | tr '\n' ' ')
check "2 the subscriber sees OnOff FALSE, TRUE, FALSE (priming, command, revert): $seq" bash -c "[[ '$seq' == *'FALSE TRUE FALSE'* ]]"

# 3. A callback past the deadline (8 s): TIMEOUT (0x94) at about 5 s, before chip-tool gives up.
dut 3 -delay 8s
ct on-hang onoff on $NODE 1
check "3 On with an 8 s callback: TIMEOUT (0x94)" test "$(st on-hang)" = "Status=0x94"
check "3 answered after 5-6 s" between "$(elapsed on-hang)" 5 6
sleep 4
ct onoff-3 onoff read on-off $NODE 1
check "3 the late callback succeeded: OnOff TRUE" has onoff-3 "OnOff: TRUE"
docker exec "$CT" pkill -INT -f /out/loom-dut || true

for c in on-slow level-slow off-slow on-fail level-fail on-hang; do
  echo "== $c: $(st $c), $(elapsed $c) s, retransmissions $(retx $c)"
done
echo "== DUT (light lines)"; grep -hE "light:|CASE established" "$OUT"/dut-*.log | tail -14
printf "%s" "$report"
if [ "$pass" = "$total" ]; then
  echo "PASS ($pass/$total): commands answered after the callbacks, failures reverted, hung callbacks timed out"
else
  echo "FAIL ($pass/$total): see $OUT/*.log"
  exit 1
fi

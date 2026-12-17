#!/usr/bin/env bash
# Runs the official Matter certification tests against cmd/loom-dut -light, or -bridge with
# CERT_DUT=bridge (manual, not in CI).
#
#   contract/certtests/run.sh [python | yaml] [TC ...]
#
# python: TC_*.py from the chip-cert-bins image (src/python_testing), through contract/cert/run.sh;
#         list python.txt.
# yaml:   Test_TC_*.yaml (src/app/tests/suites/certification) through chip-tool's websocket server
#         and the chipyaml runner, as the Test Harness runs them; list yaml.txt. The runner and
#         the YAML files come from a sparse checkout of connectedhomeip at the image's commit in
#         out/chip-src (~15 MB, fetched once).
# No mode: python, then yaml. Each TC gets a fresh DUT and state, with loom-dut-<CERT_DUT>.pics;
# the bridge's lists are bridge-python.txt and bridge-yaml.txt. A list line carries the TC's own
# arguments (YAML: config overrides such as --endpoint 5). The bridge DUT reads the python tests'
# app-pipe commands from /tmp/loom_app_pipe; loom-dut-bridge-ci.pics adds PICS_SDK_CI_ONLY for the
# TCs that only use the pipe under that code.
# The light DUT listens on UDP 5541 with discriminator 2841 (short discriminator 11), the bridge on
# 5544 with 1544 (short 6), so they can run next to another DUT on 5540/3840: a manual code carries
# only the short discriminator, and 3841 would match 3840. CERT_DUT_PORT and CERT_DISCRIMINATOR
# change them. Logs: out/certtests/ (out/certtests-bridge/ for the bridge; CERT_OUT).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
KIND=${CERT_DUT:-light}
case $KIND in
  light) FLAGS=-light PREFIX= DEFPORT=5541 DEFDISC=2841 SUFFIX= ;;
  bridge) FLAGS="-bridge -app-pipe /tmp/loom_app_pipe" PREFIX=bridge- DEFPORT=5544 DEFDISC=1544 SUFFIX=-bridge ;;
  *) echo "run.sh: CERT_DUT is light or bridge" >&2; exit 2 ;;
esac
# The DUT advertises on eth0 only: with host networking it otherwise also answers on the veth
# links of other containers in the Docker VM, and a controller that picked one loses the session
# when that container restarts ("No such device"). CERT_MDNS_IFACE changes it.
FLAGS="$FLAGS -mdns-iface ${CERT_MDNS_IFACE:-eth0}"
OUT=${CERT_OUT:-$ROOT/out/certtests$SUFFIX}
DISCRIMINATOR=${CERT_DISCRIMINATOR:-$DEFDISC}
PORT=${CERT_DUT_PORT:-$DEFPORT}
PICS=loom-dut-$KIND.pics
TIMEOUT=${CERT_TIMEOUT:-600}
IMAGE=$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")
SRC=$ROOT/out/chip-src
mkdir -p "$OUT"

MODE=all
if [ "${1:-}" = python ] || [ "${1:-}" = yaml ]; then MODE=$1; shift; fi

# list <file> <prefix> [TC ...]: the list, or only the named TCs with that prefix (with the list's arguments).
list() {
  local f=$1 prefix=$2 out=$OUT/selected-$(basename "$1"); shift 2
  if [ $# -eq 0 ]; then sed -e 's/#.*//' -e 's/[[:space:]]*$//' "$f" | grep -v '^[[:space:]]*$' >"$out" || true
  else
    : >"$out"
    for tc in "$@"; do
      [[ $tc == "$prefix"* ]] || continue
      grep -E "^$tc( |$)" "$f" >>"$out" || echo "$tc" >>"$out"
    done
  fi
  echo "$out"
}

(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/loom-dut" ./cmd/loom-dut)
cp "$HERE/$PICS" "$OUT/$PICS"
{ cat "$HERE/$PICS"; echo PICS_SDK_CI_ONLY=1; } >"$OUT/loom-dut-$KIND-ci.pics"
# A second thermostat with other features (the bridge's air conditioner): <name>.tstat.pics
# replaces the TSTAT lines; its list lines pass /out/<name>.pics with --PICS.
for f in "$HERE"/loom-dut-"$KIND"-*.tstat.pics; do
  [ -e "$f" ] || continue
  { grep -v '^TSTAT\.' "$HERE/$PICS"; cat "$f"; } >"$OUT/$(basename "$f" .tstat.pics).pics"
done

STATUS=0
PYLIST=$(list "$HERE/${PREFIX}python.txt" TC_ "$@") YAMLLIST=$(list "$HERE/${PREFIX}yaml.txt" Test_ "$@")
if [ $MODE != yaml ] && [ -s "$PYLIST" ]; then
  # contract/cert/run.sh appends example-app flags: --discriminator D --passcode P --KVS file.
  cat >"$OUT/dut.sh" <<SH
#!/bin/sh
exec /out/loom-dut $FLAGS -listen '[::]:$PORT' -discriminator "\$2" -passcode "\$4" -store "\$6.d"
SH
  chmod +x "$OUT/dut.sh"
  CERT_OUT=$OUT CERT_DISCRIMINATOR=$DISCRIMINATOR CERT_NAME=loom-certtests-$$ CERT_TIMEOUT=$TIMEOUT \
    CERT_ARGS="--PICS /out/$PICS ${CERT_ARGS:-}" \
    "$ROOT/contract/cert/run.sh" "$PYLIST" image:/out/dut.sh || STATUS=1
fi
[ $MODE = python ] || [ ! -s "$YAMLLIST" ] && exit $STATUS

# YAML: the runner and tests at the image's commit.
COMMIT=${IMAGE##*:}
if [ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null)" != "$COMMIT" ]; then
  rm -rf "$SRC" && mkdir -p "$SRC"
  git -C "$SRC" init -q
  git -C "$SRC" remote add origin https://github.com/project-chip/connectedhomeip.git
  git -C "$SRC" sparse-checkout set --no-cone /SPECIFICATION_VERSION scripts/tests/chipyaml scripts/tests/chiptest \
    src/app/zap-templates/zcl/data-model/chip 'src/app/tests/suites/certification/Test_TC_*.yaml'
  git -C "$SRC" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$SRC" checkout -q FETCH_HEAD
fi

NAME=loom-certtests-yaml-$$
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$NAME" --network host -v "$OUT:/out" -v "$SRC:/src:ro" --entrypoint sleep "$IMAGE" infinity >/dev/null
dx() { docker exec "$NAME" bash -c "$1"; }
dx 'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits'

RESULTS=() FAILED=0
while read -r tc extra; do
  [ -n "$tc" ] || continue
  echo "== $tc"
  log=$OUT/$tc.log start=$(date +%s)
  # Fresh DUT and chip-tool storage, commissioned as node 0x12344321 (the YAML tests' default nodeId).
  dx "rm -rf /tmp/$tc /tmp/chip_*; mkdir -p /tmp/$tc"
  docker exec -d "$NAME" bash -c "exec /out/loom-dut $FLAGS -listen '[::]:$PORT' -discriminator $DISCRIMINATOR -store /tmp/$tc >/out/$tc.dut.log 2>&1"
  sleep 1.5
  set +e
  dx "cd /tmp && timeout 120 /root/apps/chip-tool pairing onnetwork-long 0x12344321 20202021 $DISCRIMINATOR" >"$OUT/$tc.pairing.log" 2>&1
  if ! grep -q "commissioning completed with success" "$OUT/$tc.pairing.log"; then
    RESULTS+=("$tc|FAIL|$(($(date +%s) - start))|chip-tool commissioning failed (see $tc.pairing.log)"); FAILED=$((FAILED + 1))
  else
    dx "cd /src && timeout $TIMEOUT python3 scripts/tests/chipyaml/chiptool.py tests $tc --server_path /root/apps/chip-tool \
      --PICS /out/$PICS $extra" >"$log" 2>&1
    code=$?
    sum=$(sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -m1 -oE 'Test finished in [0-9]+ms with [0-9]+ success, [0-9]+ errors and [0-9]+ warnings' || true)
    steps=$(sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -m1 -oE '[0-9]+ steps runned and [0-9]+ steps skipped' || true)
    secs=$(($(date +%s) - start))
    if [ $code -eq 0 ] && [[ $sum == *" 0 errors"* ]]; then
      RESULTS+=("$tc|PASS|$secs|$steps")
    else
      why=$(sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -m1 -A3 -E '✘|Error:' | tr -s ' \n' ' ' | cut -c1-200 || true)
      [ $code -eq 124 ] && why="timeout after ${TIMEOUT}s"
      RESULTS+=("$tc|FAIL|$secs|${why:-see $log}"); FAILED=$((FAILED + 1))
    fi
  fi
  set -e
  dx "pkill -x loom-dut; sleep 0.5" || true
done <"$YAMLLIST"

echo
printf '%-32s %-6s %6s  %s\n' TEST RESULT SECS DETAIL
for r in "${RESULTS[@]}"; do
  IFS='|' read -r tc res secs why <<<"$r"
  printf '%-32s %-6s %6s  %s\n' "$tc" "$res" "$secs" "$why"
done
echo "$(( ${#RESULTS[@]} - FAILED )) passed, $FAILED failed; logs in $OUT"
[ $FAILED -eq 0 ] && exit $STATUS
exit 1

#!/usr/bin/env bash
# Runs connectedhomeip python certification tests (TC_*.py) against a DUT.
#
#   contract/cert/run.sh <list-file> <dut>
#
# <dut> is one of:
#   host:port        a DUT already running on the network; commissioned by the first TC, reused after
#   image:<command>  started inside the cert image, fresh for every TC; gets
#                    --discriminator, --passcode and --KVS appended (connectedhomeip example app flags)
#   <command>        started on this host, fresh for every TC; gets CERT_DISCRIMINATOR,
#                    CERT_PASSCODE and CERT_STATE_DIR (empty directory) in its environment
#
# List file: one TC per line, optional extra script arguments after it, # for comments.
# @precommission among the arguments: commission in a run of its own (--commission-only) first,
# then run the TC on that fabric without a setup code (no PASE race in tests that try PASE too).
# Commissioning is on-network: the test harness finds the DUT over DNS-SD by discriminator.
#
# Environment:
#   CERT_IMAGE          image (default: pinned below)
#   CERT_DISCRIMINATOR  default 3840
#   CERT_PASSCODE       passcode the tests use, default 20202021
#   CERT_DUT_PASSCODE   passcode the DUT is started with, default CERT_PASSCODE
#   CERT_TIMEOUT        seconds per TC, default 600
#   CERT_OUT            log directory, default out/cert
#   CERT_HOST_DBUS=1    use the host's avahi through /run/dbus instead of one in the container (Linux)
#   CERT_ARGS           extra script arguments for every TC (paths inside the container, e.g. --PICS /out/x.pics)
#   CERT_NAME           container name, default loom-cert-<pid>
set -euo pipefail

# Newest tag on 13.12.2026; every published tag is linux/arm64 only (no amd64).
CERT_IMAGE=${CERT_IMAGE:-connectedhomeip/chip-cert-bins:5de501020570e0d9d3fd1facd65e0775790e2b44}
DISCRIMINATOR=${CERT_DISCRIMINATOR:-3840}
PASSCODE=${CERT_PASSCODE:-20202021}
DUT_PASSCODE=${CERT_DUT_PASSCODE:-$PASSCODE}
TIMEOUT=${CERT_TIMEOUT:-600}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${CERT_OUT:-$ROOT/out/cert}
SDK=/root/python_testing/scripts/sdk

die() { echo "run.sh: $*" >&2; exit 2; }

[ $# -eq 2 ] || die "usage: $0 <list-file> <host:port | image:<command> | <command>>"
LIST=$1 DUT=$2
[ -f "$LIST" ] || die "no list file $LIST"
command -v docker >/dev/null || die "docker is not installed"
docker info >/dev/null 2>&1 || die "docker daemon is not reachable"

LINES=()
while IFS= read -r l; do LINES+=("$l"); done < <(sed -e 's/#.*//' -e 's/[[:space:]]*$//' "$LIST" | grep -v '^[[:space:]]*$' || true)
if [ ${#LINES[@]} -eq 0 ]; then
  echo "No test cases in $LIST."
  exit 0
fi

DUTCMD=""
if [[ $DUT == image:* ]]; then
  MODE=image DUTCMD=${DUT#image:}
elif [[ $DUT =~ ^[^[:space:]]+:[0-9]+$ ]]; then
  MODE=external
  echo "DUT $DUT: the harness finds it over DNS-SD by discriminator $DISCRIMINATOR; it must be in commissioning mode."
else
  MODE=host DUTCMD=$DUT
fi

if ! docker image inspect "$CERT_IMAGE" >/dev/null 2>&1; then
  echo "Pulling $CERT_IMAGE (about 1.9 GB unpacked)..."
  docker pull "$CERT_IMAGE" >/dev/null || die "cannot pull $CERT_IMAGE"
fi

mkdir -p "$OUT"
NAME=${CERT_NAME:-loom-cert-$$}
MOUNTS=(-v "$ROOT/third_party/connectedhomeip/credentials/paa-root-certs:/paa:ro" -v "$OUT:/out")
[ "${CERT_HOST_DBUS:-}" = 1 ] && MOUNTS+=(-v /run/dbus:/run/dbus)
HOSTPID=""
cleanup() {
  [ -n "$HOSTPID" ] && kill "$HOSTPID" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$NAME" --network host "${MOUNTS[@]}" --entrypoint sleep "$CERT_IMAGE" infinity >/dev/null \
  || die "cannot start the cert container"
dx() { docker exec "$NAME" bash -c "$1"; }

[ "$(dx 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6')" = 0 ] || die "IPv6 is disabled in the container network"
if [ "${CERT_HOST_DBUS:-}" != 1 ]; then
  dx 'mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits' \
    || die "cannot start dbus and avahi in the container"
fi

start_dut() { # $1: state dir name
  case $MODE in
    image)
      docker exec -d -w /tmp "$NAME" bash -c "rm -rf /tmp/$1; mkdir -p /tmp/$1; echo \$\$ > /tmp/$1/pid;
        exec $DUTCMD --discriminator $DISCRIMINATOR --passcode $DUT_PASSCODE --KVS /tmp/$1/kvs > /out/$1.dut.log 2>&1" ;;
    host)
      local state
      state=$(mktemp -d)
      CERT_DISCRIMINATOR=$DISCRIMINATOR CERT_PASSCODE=$DUT_PASSCODE CERT_STATE_DIR=$state \
        bash -c "$DUTCMD" >"$OUT/$1.dut.log" 2>&1 &
      HOSTPID=$! ;;
  esac
  sleep "${CERT_DUT_STARTUP:-2}"
}

dut_alive() { # $1: state dir name
  case $MODE in
    image) dx "kill -0 \$(cat /tmp/$1/pid 2>/dev/null) 2>/dev/null" ;;
    host) kill -0 "$HOSTPID" 2>/dev/null ;;
    *) true ;;
  esac
}

stop_dut() {
  case $MODE in
    image) dx "kill \$(cat /tmp/$1/pid 2>/dev/null) 2>/dev/null; sleep 1" || true ;;
    host) pkill -P "$HOSTPID" 2>/dev/null || true; kill "$HOSTPID" 2>/dev/null || true; wait "$HOSTPID" 2>/dev/null || true; HOSTPID="" ;;
  esac
}

# reason prints why a TC log failed, in one line.
reason() {
  local log=$1 r=""
  if grep -q 'test_run_commissioning FAIL' "$log"; then
    r=$(grep -m1 -oE "Failed to verify peer's MAC.*" "$log" || true)
    [ -z "$r" ] && r=$(grep -oE '(ChipStackError|Failed to commission): .*' "$log" | tail -1 | sed 's/^[^:]*: //' || true)
    r="commissioning failed: $r"
  fi
  [ -z "$r" ] && r=$(grep -m1 -A3 'failed for the following reason' "$log" | sed -n 's/^\* Details=//p' | head -1 || true)
  [ -z "$r" ] && r=$(grep -E 'Error|Exception' "$log" | grep -vE 'BLE|PAF|NFC|Meshcop|meshcop|Long discriminator' | tail -1 || true)
  echo "${r:-see $log}" | cut -c1-160
}

RESULTS=() FAILED=0 SKIPPED=0 FIRST=1
for line in "${LINES[@]}"; do
  read -r tc extra <<<"$line"
  log=$OUT/$tc.log
  start=$(date +%s)
  if ! dx "test -f $SDK/$tc.py"; then
    RESULTS+=("$tc|FAIL|0|not in the image ($SDK/$tc.py)"); FAILED=$((FAILED + 1)); continue
  fi
  if [ "$MODE" = external ]; then
    storage=/out/shared-admin.json
    commission=""
    [ $FIRST = 1 ] && commission="--commissioning-method on-network --discriminator $DISCRIMINATOR --passcode $PASSCODE"
    [ $FIRST = 1 ] && dx "rm -f $storage"
  else
    storage=/tmp/$tc-admin.json
    commission="--commissioning-method on-network --discriminator $DISCRIMINATOR --passcode $PASSCODE"
    dx "rm -f $storage"
    start_dut "$tc"
    if ! dut_alive "$tc"; then
      RESULTS+=("$tc|FAIL|0|DUT is not running after start (see $OUT/$tc.dut.log)"); FAILED=$((FAILED + 1)); continue
    fi
  fi
  echo "== $tc"
  if [[ " $extra " == *" @precommission "* ]]; then
    extra=$(echo " $extra " | sed 's/ @precommission / /')
    if [ -n "$commission" ]; then
      docker exec -w /tmp "$NAME" timeout 120 python3 "$SDK/$tc.py" --storage-path "$storage" \
        --paa-trust-store-path /paa $commission --commission-only >"$OUT/$tc.commission.log" 2>&1 || true
      commission=""
      sleep 2 # past the 1 s that mDNS caches keep a commissionable record after its goodbye
    fi
  fi
  set +e
  docker exec -w /tmp "$NAME" timeout "$TIMEOUT" python3 "$SDK/$tc.py" --storage-path "$storage" \
    --paa-trust-store-path /paa $commission ${CERT_ARGS:-} $extra >"$log" 2>&1
  code=$?
  set -e
  FIRST=0
  [ "$MODE" != external ] && stop_dut "$tc"
  secs=$(($(date +%s) - start))
  summary=$(grep -m1 -oE 'Test results: Error 0, Executed [1-9][0-9]*, Failed 0, .*' "$log" || true)
  # The TC's own class (not CommissionDeviceTest) passed nothing and skipped all: not applicable.
  skipped=$(grep 'Summary for test class' "$log" | grep -v CommissionDeviceTest | grep -E 'Error 0, .*Failed 0, Passed 0, Requested [0-9]+, Skipped [1-9]' || true)
  if [ $code -eq 0 ] && [ -n "$skipped" ]; then
    RESULTS+=("$tc|SKIP|$secs|not applicable (all steps skipped)"); SKIPPED=$((SKIPPED + 1))
  elif [ $code -eq 0 ] && [ -n "$summary" ]; then
    RESULTS+=("$tc|PASS|$secs|${summary#Test results: }")
  else
    why=$(reason "$log")
    [ $code -eq 124 ] && why="timeout after ${TIMEOUT}s"
    RESULTS+=("$tc|FAIL|$secs|$why"); FAILED=$((FAILED + 1))
  fi
done

echo
printf '%-32s %-6s %6s  %s\n' TEST RESULT SECS DETAIL
for r in "${RESULTS[@]}"; do
  IFS='|' read -r tc res secs why <<<"$r"
  printf '%-32s %-6s %6s  %s\n' "$tc" "$res" "$secs" "$why"
done
echo "$(( ${#RESULTS[@]} - FAILED - SKIPPED )) passed, $FAILED failed, $SKIPPED skipped; logs in $OUT"
[ $FAILED -eq 0 ]

#!/usr/bin/env bash
# Proves run.sh reports both outcomes: the reference app passes selftest.txt,
# and a broken DUT (wrong passcode, DUT not running) fails with a clear message.
set -uo pipefail
cd "$(dirname "$0")"
APP=image:/root/apps/chip-all-clusters-app
out=$(mktemp -d)
one=$out/one.txt
grep -m1 '^TC_' selftest.txt >"$one"
fail=0

check() { # name, want exit (0 or 1), pattern, run.sh args...
  local name=$1 want=$2 pat=$3; shift 3
  echo "### $name"
  local log=$out/${name// /_}.log
  "$@" 2>&1 | tee "$log"
  local code=${PIPESTATUS[0]}
  if [ "$code" -ne "$want" ] || ! grep -qE "$pat" "$log"; then
    echo "SELFTEST FAIL: $name: exit $code (want $want), pattern '$pat'"
    fail=1
  else
    echo "selftest ok: $name"
  fi
}

check "reference app passes" 0 ' PASS ' ./run.sh selftest.txt "$APP"
check "wrong passcode fails" 1 'FAIL .*commissioning failed' \
  env CERT_DUT_PASSCODE=20202021 CERT_PASSCODE=20202022 CERT_TIMEOUT=${CERT_TIMEOUT:-180} ./run.sh "$one" "$APP"
check "DUT not running fails" 1 'FAIL .*DUT is not running' ./run.sh "$one" image:/bin/false
rm -rf "$out"
[ $fail -eq 0 ] && echo "contract-cert-selftest: all outcomes as expected"
exit $fail

#!/usr/bin/env bash
# Manual PASE interop check (not in CI): chip-tool from the chip-cert-bins image
# runs PASE against contract/pase/dut inside one container, over loopback.
#
#   contract/pase/run.sh
#
# Passes when the DUT reports an Interaction Model message decrypted on the new
# PASE session, i.e. both sides derived the same keys. chip-tool then fails to
# commission (the DUT has no clusters); that is expected.
# Environment: PASE_IMAGE (default: the image contract/cert pins), PASE_ADDR (default ::1).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${PASE_IMAGE:-$(sed -n 's/^CERT_IMAGE=\${CERT_IMAGE:-\(.*\)}$/\1/p' "$ROOT/contract/cert/run.sh")}
ADDR=${PASE_ADDR:-::1}
OUT=$ROOT/out/pase
[ -n "$IMAGE" ] || { echo "run.sh: cannot find the image tag in contract/cert/run.sh" >&2; exit 2; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "run.sh: docker is not reachable" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/dut.log "$OUT"/chip-tool.log "$OUT"/dut.exit
# The image is linux/arm64 only.
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/dut" ./contract/pase/dut)

# chip-tool needs dbus and avahi at start-up even when it never browses (as in contract/cert/run.sh).
docker run --rm --platform linux/arm64 -v "$OUT:/out" --entrypoint bash "$IMAGE" -c "
  mkdir -p /run/dbus && rm -f /run/dbus/pid && dbus-daemon --system --fork && avahi-daemon --daemonize --no-drop-root --no-rlimits
  /out/dut -listen '[::]:5540' -timeout 90s > /out/dut.log 2>&1 &
  pid=\$!
  sleep 1
  timeout 60 /root/apps/chip-tool pairing already-discovered 0x12344321 20202021 $ADDR 5540 > /out/chip-tool.log 2>&1 || true
  wait \$pid; echo \$? > /out/dut.exit
"

echo "== dut"; cat "$OUT/dut.log"
echo "== chip-tool (PASE lines)"; grep -Ei 'pase|spake|pbkdf|secure session|session establish' "$OUT/chip-tool.log" | head -20 || true
if [ "$(cat "$OUT/dut.exit")" = 0 ]; then
  echo "PASS: chip-tool and vclu-loom established PASE and the DUT decrypted chip-tool's next message"
else
  echo "FAIL: see $OUT/dut.log and $OUT/chip-tool.log"
  exit 1
fi

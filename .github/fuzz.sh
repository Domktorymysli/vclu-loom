#!/usr/bin/env bash
# Runs every Fuzz* target in the module for the given time (default 10s).
set -euo pipefail
fuzztime=${1:-10s}
grep -rl --include='*_test.go' '^func Fuzz' . | sort | while read -r file; do
  pkg=./$(dirname "${file#./}")
  for target in $(grep -oE '^func Fuzz[A-Za-z0-9_]+' "$file" | cut -d' ' -f2); do
    echo "== $pkg $target ($fuzztime)"
    # Go's fuzzer can stop with "context deadline exceeded" at the time limit; retry once.
    if ! out=$(go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" 2>&1); then
      echo "$out"
      grep -q 'context deadline exceeded' <<<"$out" || exit 1
      echo "== retry after deadline flake"
      go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime"
    else
      echo "$out" | tail -1
    fi
  done
done

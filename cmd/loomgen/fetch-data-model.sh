#!/usr/bin/env bash
# Fetches the connectedhomeip data model XML listed in a checksum file into a local cache and
# verifies every file. The XML is not redistributed in this repository (see docs/public-release.md).
# Usage: fetch-data-model.sh <commit> <list.sha256> <cache dir>
set -euo pipefail
commit=$1 list=$2 dir=$3
version=$(basename "$list" .sha256)
base="https://raw.githubusercontent.com/project-chip/connectedhomeip/$commit/data_model/$version"

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

mkdir -p "$dir"
fail=0
while read -r want path; do
  [ -n "$path" ] || continue
  file="$dir/$path"
  if [ ! -f "$file" ] || [ "$(sha256 "$file")" != "$want" ]; then
    mkdir -p "$(dirname "$file")"
    curl -fsSL --retry 3 -o "$file.tmp" "$base/$path"
    mv "$file.tmp" "$file"
  fi
  if [ "$(sha256 "$file")" != "$want" ]; then
    echo "fetch-data-model: checksum mismatch for $path" >&2
    rm -f "$file"
    fail=1
  fi
done <"$list"
exit $fail

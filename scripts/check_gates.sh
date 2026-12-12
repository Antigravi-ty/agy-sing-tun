#!/usr/bin/env bash
set -euo pipefail

export GOROOT="${GOROOT:-/tmp/go}"
export GOPATH="${GOPATH:-/tmp/go-path}"
export GOMODCACHE="${GOMODCACHE:-/tmp/go-mod}"
export GOCACHE="${GOCACHE:-/tmp/go-build}"
export CGO_ENABLED="${CGO_ENABLED:-0}"
export PATH="${GOROOT}/bin:${GOPATH}/bin:${PATH}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[check_gates] 1. gofmt -l"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "[check_gates] ERROR: unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "[check_gates] 2. go vet ./..."
go vet ./...

echo "[check_gates] 3. go test -v ./..."
go test -v ./...

echo "[check_gates] 4. file-size check (soft: <=400L/12KB, hard: <=800L/18KB)"
hard_fail=0
while IFS= read -r -d '' f; do
  lines="$(wc -l < "$f")"
  bytes="$(wc -c < "$f")"
  if [ "$lines" -gt 800 ] || [ "$bytes" -gt 18432 ]; then
    echo "[check_gates] HARD FAIL: $f (${lines}L, ${bytes}B > 800L/18KB)" >&2
    hard_fail=1
  elif [ "$lines" -gt 400 ] || [ "$bytes" -gt 12288 ]; then
    echo "[check_gates] SOFT WARN: $f (${lines}L, ${bytes}B > 400L/12KB)"
  fi
done < <(find . -maxdepth 3 -type f \( -name '*.go' -o -name '*.sh' \) -print0)

if [ "$hard_fail" -ne 0 ]; then
  exit 1
fi

echo "[check_gates] ALL GATES PASSED"

#!/usr/bin/env bash
set -euo pipefail

GO_VERSION="1.27.5"
GO_TARBALL_URL="https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"

mkdir -p /tmp/go-dl /tmp/go-path /tmp/go-mod /tmp/go-build

need_install=0
if [ ! -x /tmp/go/bin/go ]; then
  need_install=1
elif ! /tmp/go/bin/go version | grep -q "go${GO_VERSION}"; then
  need_install=1
fi

if [ "$need_install" -eq 1 ]; then
  echo "[doctor] Installing Go ${GO_VERSION} into /tmp/go (tmpfs)..."
  curl -fsSL "$GO_TARBALL_URL" -o "/tmp/go-dl/go${GO_VERSION}.tar.gz"
  rm -rf /tmp/go
  tar -C /tmp -xzf "/tmp/go-dl/go${GO_VERSION}.tar.gz"
  rm -f "/tmp/go-dl/go${GO_VERSION}.tar.gz"
fi

export GOROOT=/tmp/go
export GOPATH=/tmp/go-path
export GOMODCACHE=/tmp/go-mod
export GOCACHE=/tmp/go-build
export PATH="/tmp/go/bin:/tmp/go-path/bin:${PATH}"

# Check OverlayFS cleanliness (ensure no Go toolchain/caches pollute /)
for dirty_dir in /root/go /root/.cache/go-build /usr/local/go; do
  if [ -e "$dirty_dir" ]; then
    echo "[doctor] WARNING: found Go directory on OverlayFS: $dirty_dir (should live under /tmp)" >&2
  fi
done

if [ -d /workspace/agy-sing-tun ]; then
  cd /workspace/agy-sing-tun
fi

echo "[doctor] $(go version)"
if [ ! -f go.mod ]; then
  echo "[doctor] ERROR: go.mod not found in $(pwd)" >&2
  exit 1
fi
go mod verify || go mod download
echo "[doctor] OK: tmpfs Go environment ready (GOROOT=$GOROOT GOMODCACHE=$GOMODCACHE GOCACHE=$GOCACHE)"

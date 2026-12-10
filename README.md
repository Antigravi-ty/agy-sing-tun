# agy-sing-tun

Minimal GPLv3 TUN-to-SOCKS5 bridge powered by [`sagernet/sing-tun`](https://github.com/sagernet/sing-tun) (with gVisor netstack) and an atomic hot-swap HTTP control plane for zero-drop `sing-box` core switching.

## Features
- Creates and owns the `utun` / `tun` interface via `sagernet/sing-tun`.
- Forwards TCP, UDP, and DNS packets to a configurable local SOCKS5 upstream (e.g., `127.0.0.1:11400`).
- Exposes a local HTTP control API (`-control 127.0.0.1:11409`) to hot-switch the upstream SOCKS5 port (`11400` <-> `11401`) without recreating `utun` or dropping existing connections.

## Build (with gVisor)
```bash
# Linux amd64
GOOS=linux GOARCH=amd64 go build -tags with_gvisor -o agy-sing-tun-linux-amd64 .

# macOS Apple Silicon (darwin/arm64)
GOOS=darwin GOARCH=arm64 go build -tags with_gvisor -o agy-sing-tun-darwin-arm64 .
```

## Control API
- `GET /health` -> `{"ok":true}`
- `GET /status` -> `{"upstream":"127.0.0.1:11400","activeConns":0,"totalSwitches":0}`
- `POST /switch` with `{"upstream":"127.0.0.1:11401"}` -> atomically switches new connections to the new upstream.

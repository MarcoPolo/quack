#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
export CGO_ENABLED=0
# Keep the kernel socket limits and suppress repeated quic-go warning logs.
export QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true
go build -o "$build_dir/quicbench10" ./cmd/quicbench10
python3 bench/transfer10m.py "$build_dir/quicbench10" "$@"

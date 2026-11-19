#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 SERVER_SSH CLIENT_SSH SERVER_IP" >&2
    echo "Build first with: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o quicbenchnet ./cmd/quicbenchnet" >&2
    echo "Set QUICBENCHNET_BIN to use a different binary or QUICBENCHNET_PORT to change the UDP port." >&2
    exit 2
fi

server_ssh=$1
client_ssh=$2
binary=${QUICBENCHNET_BIN:-./quicbenchnet}
port=${QUICBENCHNET_PORT:-44330}
if [[ ! -f $binary ]]; then
    echo "Prebuilt binary not found: $binary" >&2
    exit 2
fi
server_ip=$(python3 - "$3" "$port" <<'PY'
import ipaddress
import sys

ip, port = sys.argv[1:]
if "%" in ip or not (port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
    sys.exit("Expected an unscoped SERVER_IP and a UDP port between 1 and 65535")
try:
    addr = ipaddress.ip_address(ip)
except ValueError as exc:
    sys.exit(str(exc))
if addr.is_unspecified:
    sys.exit("SERVER_IP must be a destination IP")
print(addr)
PY
)
if [[ $server_ip == *:* ]]; then
    bind="[::]:$port"
    peer="[$server_ip]:$port"
else
    bind="0.0.0.0:$port"
    peer="$server_ip:$port"
fi

results=$(mktemp -d "$PWD/quicbenchnet-results.XXXXXXXX")
echo "Raw results: $results"
ssh_options=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
server_dir=
client_dir=
server_job=

remote() {
    local limit=$1
    shift
    timeout -k 5s "$limit" ssh -T "${ssh_options[@]}" -- "$@"
}

stop_server() {
    if [[ -n $server_job ]]; then
        remote 20s "$server_ssh" "if test -s '$server_dir/pid'; then kill -TERM \$(cat '$server_dir/pid') 2>/dev/null || true; rm -f '$server_dir/pid'; fi" || true
        local deadline=$((SECONDS + 5))
        while kill -0 "$server_job" 2>/dev/null && (( SECONDS < deadline )); do
            sleep 0.1
        done
        kill -TERM "$server_job" 2>/dev/null || true
        wait "$server_job" 2>/dev/null || true
        server_job=
    fi
}

cleanup() {
    stop_server
    if [[ -n $server_dir ]]; then remote 20s "$server_ssh" "rm -rf -- '$server_dir'" || true; fi
    if [[ -n $client_dir ]]; then remote 20s "$client_ssh" "rm -rf -- '$client_dir'" || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

new_remote_dir() {
    local dir
    dir=$(remote 20s "$1" 'mktemp -d /tmp/quicbenchnet.XXXXXXXX')
    if [[ ! $dir =~ ^/tmp/quicbenchnet\.[a-zA-Z0-9]{8}$ ]]; then
        echo "Unexpected remote temporary directory: $dir" >&2
        return 1
    fi
    printf '%s\n' "$dir"
}

wait_for_lines() {
    local file=$1 expected=$2 deadline=$((SECONDS + 20))
    while (( $(wc -l < "$file") < expected )); do
        if ! kill -0 "$server_job" 2>/dev/null || (( SECONDS >= deadline )); then
            echo "Expected $expected server JSON lines in $file" >&2
            return 1
        fi
        sleep 0.1
    done
}

server_dir=$(new_remote_dir "$server_ssh")
client_dir=$(new_remote_dir "$client_ssh")
timeout -k 5s 60s scp "${ssh_options[@]}" -- "$binary" "$server_ssh:$server_dir/quicbenchnet"
timeout -k 5s 60s scp "${ssh_options[@]}" -- "$binary" "$client_ssh:$client_dir/quicbenchnet"

for server in m-quic quic-go; do
    for client in m-quic quic-go; do
        pair="$results/$client-to-$server"
        echo "Running $client -> $server"
        : > "$pair.server.jsonl"
        # Four client phases of at most 650 seconds each share this listener.
        timeout -k 5s 2720s ssh -T "${ssh_options[@]}" -- "$server_ssh" \
            "printf '%s\\n' \"\$\$\" > '$server_dir/pid'; exec timeout -k 5s 2700s env QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true '$server_dir/quicbenchnet' server -impl '$server' -addr '$bind'" \
            > "$pair.server.jsonl" 2> "$pair.server.stderr" &
        server_job=$!
        wait_for_lines "$pair.server.jsonl" 1
        expected=1
        for workload in '1MiB:1048576:20' '100MiB:104857600:10' '1GiB:1073741824:5' 'handshake:1:500'; do
            IFS=: read -r label size runs <<< "$workload"
            mode=transfer
            if [[ $label == handshake ]]; then mode=handshake; fi
            remote 650s "$client_ssh" \
                "exec timeout -k 5s 630s env QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true '$client_dir/quicbenchnet' client -impl '$client' -server '$peer' -size '$size' -n '$runs' -mode '$mode'" \
                > "$pair.$label.client.jsonl" 2> "$pair.$label.client.stderr"
            expected=$((expected + runs))
            wait_for_lines "$pair.server.jsonl" "$expected"
        done
        stop_server
    done
done

python3 - "$results" <<'PY'
import json
from pathlib import Path
from statistics import median
import sys

root = Path(sys.argv[1])

def read(path):
    with path.open() as records:
        return [json.loads(line) for line in records]

def cpu(user, system):
    return f"{user / 1e6:.3f}/{system / 1e6:.3f}"

def table(rows):
    widths = [max(map(len, col)) for col in zip(*rows)]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())

transfers = [("Client", "Server", "Size", "Runs", "Median", "Min", "Max", "Stddev",
              "Client CPU ms (u/s)", "Server CPU ms (u/s)")]
handshakes = [("Client", "Server", "Runs", "Median ms", "P90 ms", "P99 ms", "Conns/s")]
for server in ("m-quic", "quic-go"):
    for client in ("m-quic", "quic-go"):
        pair = f"{client}-to-{server}"
        ready, *connections = read(root / f"{pair}.server.jsonl")
        if ready["type"] != "ready" or len(connections) != 535:
            sys.exit(f"{pair}: expected a ready record and 535 server samples")
        for label, size, runs in (("1MiB", 1 << 20, 20), ("100MiB", 100 << 20, 10),
                                  ("1GiB", 1 << 30, 5), ("handshake", 1, 500)):
            *samples, summary = read(root / f"{pair}.{label}.client.jsonl")
            matching = [s for s in connections if s["bytes"] == size and
                        s["type"] == "connection" and s["impl"] == server]
            if (summary["type"] != "summary" or summary["runs"] != runs or summary["bytes"] != size
                    or len(samples) != runs or len(matching) != runs
                    or any(s["type"] != "run" or s["bytes"] != size or s["impl"] != client
                           for s in samples)):
                sys.exit(f"{pair} {label}: expected {runs} matching client and server samples")
            if label == "handshake":
                h = summary["handshake"]
                handshakes.append((client, server, str(runs),
                                   *(f"{h[key] / 1e6:.3f}" for key in ("median_ns", "p90_ns", "p99_ns")),
                                   f"{h['connections_per_second']:.1f}"))
            else:
                g = summary["goodput_gbit_s"]
                transfers.append((client, server, label, str(runs),
                                  *(f"{g[key]:.3f}" for key in ("median", "min", "max", "stddev")),
                                  cpu(summary["median_cpu_user_ns"], summary["median_cpu_sys_ns"]),
                                  cpu(median(s["cpu_user_ns"] for s in matching),
                                      median(s["cpu_sys_ns"] for s in matching))))

print("\nTransfer goodput (Gbit/s, dial to FIN) and median CPU")
table(transfers)
print("\nHandshake latency and connection rate")
table(handshakes)
PY

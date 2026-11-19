#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
    cat >&2 <<USAGE
Usage: $0 SERVER_SSH CLIENT_SSH SERVER_IP
Use "local" for an endpoint on the coordinator.
Build first with: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o quicbenchnet ./cmd/quicbenchnet
Set QUICBENCHNET_PAIRS to a space-separated list of client:server pairs.
Set QUICBENCHNET_SIZES, QUICBENCHNET_RUNS, or QUICBENCHNET_HANDSHAKES to limit the workloads.
Set QUICLY_SERVER_BIN and QUICLY_CLIENT_BIN to the CLI paths on the respective endpoints.
USAGE
    exit 2
fi

server_ssh=$1
client_ssh=$2
binary=${QUICBENCHNET_BIN:-./quicbenchnet}
port=${QUICBENCHNET_PORT:-44330}
runs=${QUICBENCHNET_RUNS:-5}
handshakes=${QUICBENCHNET_HANDSHAKES:-500}
phase_timeout=${QUICBENCHNET_PHASE_TIMEOUT:-630}
read -r -a sizes <<< "${QUICBENCHNET_SIZES-1MiB 100MiB 1GiB}"
read -r -a pairs <<< "${QUICBENCHNET_PAIRS-}"
quicly_server_bin=${QUICLY_SERVER_BIN:-${QUICLY_BIN:-quicly-cli}}
quicly_client_bin=${QUICLY_CLIENT_BIN:-${QUICLY_BIN:-quicly-cli}}
cert=${QUICBENCHNET_CERT:-}
key=${QUICBENCHNET_KEY:-}

die() { echo "$*" >&2; exit 2; }

[[ -x $binary ]] || die "Prebuilt executable missing: $binary"
[[ $runs =~ ^[1-9][0-9]*$ && $handshakes =~ ^(0|[1-9][0-9]*)$ && $phase_timeout =~ ^[1-9][0-9]*$ ]] ||
    die "Expected positive run count and phase timeout, and a nonnegative handshake count"
if [[ -n $cert || -n $key ]]; then
    [[ -f $cert && -f $key ]] || die 'QUICBENCHNET_CERT and QUICBENCHNET_KEY must both name local files'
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
    peer="[$server_ip]:$port"
else
    peer="$server_ip:$port"
fi

impls=(m-quic quicly quic-go)
if (( ${#pairs[@]} == 0 )); then
    for server in "${impls[@]}"; do
        for client in "${impls[@]}"; do
            pairs+=("$client:$server")
        done
    done
fi
declare -A seen_pairs=() seen_sizes=()
for pair in "${pairs[@]}"; do
    [[ $pair =~ ^(m-quic|quicly|quic-go):(m-quic|quicly|quic-go)$ ]] || die "Invalid pair: $pair"
    [[ ! ${seen_pairs[$pair]+set} ]] || die "Duplicate pair: $pair"
    seen_pairs[$pair]=1
    if [[ $pair == *quicly* && $server_ip == *:* ]]; then
        die "quicly CLI requires an IPv4 address"
    fi
done

declare -A bytes=([1MiB]=1048576 [100MiB]=104857600 [1GiB]=1073741824 [handshake]=1)
for size in "${sizes[@]}"; do
    case $size in 1MiB|100MiB|1GiB) ;; *) die "Invalid transfer size: $size" ;; esac
    [[ ! ${seen_sizes[$size]+set} ]] || die "Duplicate transfer size: $size"
    seen_sizes[$size]=1
done
workloads=("${sizes[@]}")
if (( handshakes > 0 )); then workloads+=(handshake); fi
(( ${#workloads[@]} > 0 )) || die "Select at least one workload"

results=$(mktemp -d "$PWD/quicbenchnet-results.XXXXXXXX")
echo "Raw results: $results"
ssh_options=(-o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
server_dir=
client_dir=
server_job=
server_output=

# Quote arguments for the login shell that ssh invokes.
shell_args() {
    local arg quoted
    for arg; do
        quoted=${arg//\'/\'\\\'\'}
        printf "'%s' " "$quoted"
    done
}

node() {
    local limit=$1 host=$2
    shift 2
    if [[ $host == local ]]; then
        timeout --foreground -k 3s "$limit" "$@"
    else
        timeout -k 3s "$limit" ssh -T "${ssh_options[@]}" -- "$host" "$(shell_args "$@")"
    fi
}

copy() {
    local src=$1 host=$2 dest=$3
    if [[ $host == local ]]; then
        cp -- "$src" "$dest"
    else
        timeout -k 3s 30s scp "${ssh_options[@]}" -- "$src" "$host:$dest"
    fi
}

stop_server() {
    [[ -n $server_job ]] || return 0
    # The timeout process has our private binary path in its command line.
    node 8s "$server_ssh" sh -c '
        if test -s "$1" && read -r pid < "$1" && test -r "/proc/$pid/cmdline" &&
           tr "\000" "\n" < "/proc/$pid/cmdline" | grep -Fxq -- "$2"; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
        if test -e "$1"; then unlink "$1"; fi
    ' sh "$server_dir/pid" "$server_dir/quicbenchnet" || true
    local deadline=$((SECONDS + 5)) status=0
    while kill -0 "$server_job" 2>/dev/null; do
        if (( SECONDS >= deadline )); then
            kill -TERM "$server_job" 2>/dev/null || true
            wait "$server_job" 2>/dev/null || true
            server_job=
            echo "Timed out stopping server for $server_output" >&2
            return 1
        fi
        sleep 0.05
    done
    wait "$server_job" || status=$?
    server_job=
    if (( status != 0 )); then
        echo "Server exited with status $status for $server_output" >&2
        return "$status"
    fi
}

remove_node_dir() {
    node 8s "$1" sh -c '
        for name in pid quicbenchnet cert.pem key.pem; do
            if test -e "$1/$name"; then unlink "$1/$name"; fi
        done
        rmdir "$1"
    ' sh "$2"
}

cleanup() {
    stop_server || true
    if [[ -n $server_dir ]]; then remove_node_dir "$server_ssh" "$server_dir" || true; fi
    if [[ -n $client_dir ]]; then remove_node_dir "$client_ssh" "$client_dir" || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

new_node_dir() {
    local dir
    dir=$(node 8s "$1" mktemp -d /tmp/quicbenchnet.XXXXXXXX)
    [[ $dir =~ ^/tmp/quicbenchnet\.[a-zA-Z0-9]{8}$ ]] || die "Unexpected temporary directory: $dir"
    printf '%s\n' "$dir"
}

wait_for_lines() {
    local expected=$1 deadline=$((SECONDS + 5))
    while (( $(wc -l < "$server_output") < expected )); do
        if ! kill -0 "$server_job" 2>/dev/null || (( SECONDS >= deadline )); then
            echo "Expected $expected server JSON lines in $server_output" >&2
            return 1
        fi
        sleep 0.05
    done
}

snapshot() {
    node 8s "$1" nstat -asz UdpRcvbufErrors UdpSndbufErrors Udp6RcvbufErrors Udp6SndbufErrors > "$2"
}

server_dir=$(new_node_dir "$server_ssh")
client_dir=$(new_node_dir "$client_ssh")
copy "$binary" "$server_ssh" "$server_dir/quicbenchnet"
copy "$binary" "$client_ssh" "$client_dir/quicbenchnet"
cert_args=()
if [[ -n $cert ]]; then
    copy "$cert" "$server_ssh" "$server_dir/cert.pem"
    copy "$key" "$server_ssh" "$server_dir/key.pem"
    cert_args=(-cert "$server_dir/cert.pem" -key "$server_dir/key.pem")
fi

printf 'client\tserver\tworkload\tbytes\truns\n' > "$results/matrix.tsv"
for pair in "${pairs[@]}"; do
    IFS=: read -r client server <<< "$pair"
    for label in "${workloads[@]}"; do
        prefix="$results/$client-to-$server.$label"
        mode=transfer
        count=$runs
        if [[ $label == handshake ]]; then
            mode=handshake
            count=$handshakes
        fi
        echo "Running $client -> $server, $label x$count"
        snapshot "$server_ssh" "$prefix.server.nstat.before"
        snapshot "$client_ssh" "$prefix.client.nstat.before"
        server_output="$prefix.server.jsonl"
        node "$((phase_timeout + 20))s" "$server_ssh" sh -c '
            printf "%s\n" "$$" > "$1"
            shift
            exec "$@"
        ' sh "$server_dir/pid" timeout --foreground --preserve-status -k 3s "$((phase_timeout + 12))s" \
            env QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true "$server_dir/quicbenchnet" server \
            -impl "$server" -addr "$peer" -quicly-bin "$quicly_server_bin" "${cert_args[@]}" \
            > "$server_output" 2> "$prefix.server.stderr" &
        server_job=$!
        wait_for_lines 1
        if ! node "$((phase_timeout + 5))s" "$client_ssh" \
            timeout --foreground --preserve-status -k 3s "${phase_timeout}s" \
            env QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true "$client_dir/quicbenchnet" client \
            -impl "$client" -server "$peer" -quicly-bin "$quicly_client_bin" \
            -size "${bytes[$label]}" -n "$count" -mode "$mode" \
            > "$prefix.client.jsonl" 2> "$prefix.client.stderr"; then
            die "Client failed. See $prefix.client.stderr"
        fi
        wait_for_lines "$((count + 1))"
        stop_server
        snapshot "$client_ssh" "$prefix.client.nstat.after"
        snapshot "$server_ssh" "$prefix.server.nstat.after"
        printf '%s\t%s\t%s\t%s\t%s\n' "$client" "$server" "$label" "${bytes[$label]}" "$count" >> "$results/matrix.tsv"
    done
done

python3 - "$results" <<'PY'
import csv
import json
from pathlib import Path
from statistics import median
import sys

root = Path(sys.argv[1])

def read(prefix, side):
    with (root / f"{prefix}.{side}.jsonl").open() as records:
        return [json.loads(line) for line in records]

def udp_errors(prefix, side):
    def counters(point):
        path = root / f"{prefix}.{side}.nstat.{point}"
        return {line.split()[0]: int(line.split()[1]) for line in path.read_text().splitlines()
                if line and not line.startswith("#")}

    before, after = counters("before"), counters("after")
    return tuple(sum(after[key] - before[key] for key in (f"Udp{kind}bufErrors", f"Udp6{kind}bufErrors")
                     if key in before and key in after) for kind in ("Rcv", "Snd"))

def cpu_per_gib(user_ns, sys_ns, byte_count):
    scale = (1 << 30) / (byte_count * 1e9)
    return f"{(user_ns + sys_ns) * scale:.3f} ({user_ns * scale:.3f}/{sys_ns * scale:.3f})"

def table(rows):
    widths = [max(map(len, col)) for col in zip(*rows)]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())

cpu_keys = ("cpu_user_ns", "cpu_sys_ns")
nstat_headers = ("Client UDP errors (r/s)", "Server UDP errors (r/s)")
transfers = [("Client", "Server", "Size", "Runs", "Median", "Min", "Max", "Stddev",
              "Client CPU s/GiB (u/s)", "Server CPU s/GiB (u/s)", *nstat_headers)]
handshakes = [("Client", "Server", "Runs", "Median ms", "P90 ms", "P99 ms", "Conns/s", *nstat_headers)]
with (root / "matrix.tsv").open() as matrix:
    for row in csv.DictReader(matrix, delimiter="\t"):
        client, server, label = (row[field] for field in ("client", "server", "workload"))
        size, runs = int(row["bytes"]), int(row["runs"])
        prefix = f"{client}-to-{server}.{label}"
        mode = "handshake" if label == "handshake" else "transfer"
        ready, *connections = read(prefix, "server")
        server_total = connections.pop() if server == "quicly" else None
        *samples, summary = read(prefix, "client")
        if (ready["type"] != "ready" or ready["impl"] != server
                or summary["type"] != "summary" or summary["impl"] != client or summary["mode"] != mode
                or summary["runs"] != runs or summary["bytes"] != size or len(samples) != runs
                or len(connections) != runs
                or any(s["type"] != "run" or s["bytes"] != size or s["impl"] != client
                       or s["mode"] != mode or s["run"] != i for i, s in enumerate(samples, 1))
                or any(s["type"] != "connection" or s["impl"] != server
                       or (server != "quicly" and s["bytes"] != size) for s in connections)
                or (server_total is not None and (server_total["type"] != "server_summary"
                    or server_total["impl"] != server or server_total["connections"] != runs))):
            sys.exit(f"{prefix}: expected {runs} matching client and server samples")

        counters = tuple(f"{recv}/{send}" for recv, send in
                         (udp_errors(prefix, side) for side in ("client", "server")))
        if label == "handshake":
            h = summary["handshake"]
            handshakes.append((client, server, str(runs),
                               *(f"{h[key] / 1e6:.3f}" for key in ("median_ns", "p90_ns", "p99_ns")),
                               f"{h['connections_per_second']:.1f}", *counters))
        else:
            g = summary["goodput_gbit_s"]
            client_cpu = cpu_per_gib(*(median(s[key] for s in samples) for key in cpu_keys), size)
            if server_total is None:
                server_cpu = cpu_per_gib(*(median(s[key] for s in connections) for key in cpu_keys), size)
            else:
                server_cpu = cpu_per_gib(*(server_total[key] for key in cpu_keys), size * runs)
            transfers.append((client, server, label, str(runs),
                              *(f"{g[key]:.3f}" for key in ("median", "min", "max", "stddev")),
                              client_cpu, server_cpu, *counters))

if len(transfers) > 1:
    print("\nTransfer goodput (Gbit/s) and CPU")
    table(transfers)
if len(handshakes) > 1:
    print("\nHandshake latency and connection rate")
    table(handshakes)
PY

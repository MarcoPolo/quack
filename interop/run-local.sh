#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${TMPDIR:-/tmp}/quic-interop.XXXXXXXX")
echo "Logs and fixtures: $scratch"
server_pid=
cleanup() {
    if [[ -n $server_pid ]]; then
        kill -INT "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
peers=${INTEROP_PEERS:-/workspace/interop-peers}
quicly=$peers/quicly/build/cli
quinn=$peers/quinn-interop/quinn-interop/target/release
go build -o "$scratch/client" ./cmd/quicclient
go build -o "$scratch/server" ./cmd/quicserver
go build -o "$scratch/quic-go" ./interop/peer

cases=(handshake transfer multiplexing chacha20 retry resumption zerortt keyupdate v2 http3)
pairs=(ours:ours ours:quicly quicly:ours ours:quinn quinn:ours ours:quic-go quic-go:ours)
failed=0
printf 'date=%s commit=%s\n' "$(date -u +%FT%TZ)" "$(git rev-parse HEAD)"
printf 'quicly=%s quinn-interop=%s quinn=%s quic-go=%s\n' \
    "$(git -C "$peers/quicly" rev-parse HEAD)" \
    "$(git -C "$peers/quinn-interop" rev-parse HEAD)" \
    "$(git -C "$peers/quinn" rev-parse HEAD)" \
    "$(go list -m -f '{{.Version}}' github.com/quic-go/quic-go)"
printf 'client -> server'; printf '\t%s' "${cases[@]}"; printf '\n'

run_case() {
    local client=$1 server=$2 test=$3 dir=$scratch/$1-$2-$3
    local addr port file url rc server_rc=0 count=1 length=12
    local -a sizes paths urls client_cmd server_cmd
    paths=() urls=()
    case $test in
        handshake|v2) sizes=(1024);;
        transfer) sizes=(2097152 3145728 5242880);;
        multiplexing) sizes=(32); count=1999;;
        chacha20|keyupdate) sizes=(3145728);;
        retry) sizes=(10240);;
        resumption) sizes=(5120 10240);;
        zerortt) sizes=(32); count=40; length=250;;
        http3) sizes=(5120 10240 512000);;
    esac
    mkdir -p "$dir"/{www,downloads,certs}
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -keyout "$dir/certs/priv.key" -out "$dir/certs/cert.pem" -subj /CN=localhost \
        -addext subjectAltName=IP:127.0.0.1 >"$dir/cert.log" 2>&1 || return 1

    if [[ $test == http3 || $test == v2 || $test == zerortt || $test == resumption ||
          ( $test == chacha20 && $client == ours ) ||
          ( $test == keyupdate && $client != quinn && $client != quicly ) ]]; then
        if TESTCASE=$test ROLE=client ./run_endpoint.sh >"$dir/client.log" 2>&1; then
            return 1
        else
            return "$?"
        fi
    fi

    port=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    addr=127.0.0.1:$port
    for size in "${sizes[@]}"; do
        for ((i=0;i<count;i++)); do
            printf -v file "f%0$((length-1))d" "${#paths[@]}"
            head -c "$size" /dev/urandom >"$dir/www/$file" || return 1
            paths+=("/$file")
            urls+=("https://$addr/$file")
        done
    done
    export TESTCASE=$test REQUESTS="${urls[*]}" INTEROP_ADDR=$addr
    export INTEROP_WWW=$dir/www INTEROP_DOWNLOADS=$dir/downloads INTEROP_CERTS=$dir/certs
    local cert=$dir/certs/cert.pem key=$dir/certs/priv.key
    case $server in
        ours)
            server_cmd=("$scratch/server" -addr "$addr" -root "$INTEROP_WWW" -cert "$cert" -key "$key")
            [[ $test != retry ]] || server_cmd+=(-retry);;
        quinn) server_cmd=("$quinn/server");;
        quic-go) server_cmd=("$scratch/quic-go" server);;
        quicly)
            server_cmd=("$quicly" -a hq-interop -c "$cert" -k "$key")
            [[ $test != retry ]] || server_cmd+=(-R)
            server_cmd+=(127.0.0.1 "$port");;
    esac
    case $client in
        ours) client_cmd=("$scratch/client" -timeout 20s -ca "$cert" -out-dir "$INTEROP_DOWNLOADS" "${urls[@]}");;
        quinn) client_cmd=("$quinn/client");;
        quic-go) client_cmd=("$scratch/quic-go" client);;
        quicly)
            client_cmd=("$quicly" -a hq-interop -I 12000)
            [[ $test != chacha20 ]] || client_cmd+=(-y chacha20poly1305sha256)
            [[ $test != keyupdate ]] || client_cmd+=(-K 32)
            for file in "${paths[@]}"; do client_cmd+=(-P "$file"); done
            client_cmd+=(127.0.0.1 "$port");;
    esac
    (cd "$INTEROP_WWW" && exec "${server_cmd[@]}") >"$dir/server.log" 2>&1 &
    server_pid=$!
    # Wait for the UDP bind without sending a datagram to the endpoint.
    for ((i=0;i<100;i++)); do
        kill -0 "$server_pid" 2>/dev/null || break
        if [[ -n $(ss -Hlun "sport = :$port") ]]; then break; fi
        sleep .02
    done
    rc=0
    if kill -0 "$server_pid" 2>/dev/null; then
        (cd "$INTEROP_DOWNLOADS" && exec timeout -k 2s 25s "${client_cmd[@]}") >"$dir/client.log" 2>&1 || rc=$?
        kill -INT "$server_pid" 2>/dev/null || true
    fi
    wait "$server_pid" || server_rc=$?
    server_pid=
    if ((rc == 127 || server_rc == 127)); then return 127; fi
    if ((rc != 0 || (server_rc != 0 && server_rc != 130))); then
        echo "$client -> $server $test: client exit $rc, server exit $server_rc" >&2
        return 1
    fi
    for file in "${paths[@]}"; do
        local download=$file
        [[ $client != quicly ]] || download+=.downloaded
        if ! cmp -s "$INTEROP_WWW$file" "$INTEROP_DOWNLOADS$download"; then
            echo "$client -> $server $test: missing or different $download" >&2
            return 1
        fi
    done
}

for pair in "${pairs[@]}"; do
    [[ -z ${INTEROP_PAIR:-} || $INTEROP_PAIR == "$pair" ]] || continue
    printf '%s -> %s' "${pair%:*}" "${pair#*:}"
    for test in "${cases[@]}"; do
        rc=0
        if [[ -n ${INTEROP_CASE:-} && $INTEROP_CASE != "$test" ]]; then
            printf '\t-'
            continue
        fi
        run_case "${pair%:*}" "${pair#*:}" "$test" || rc=$?
        case $rc in
            0) printf '\tpass';;
            127) printf '\tunsupported';;
            *) printf '\tfail'; failed=1;;
        esac
    done
    printf '\n'
done
exit "$failed"

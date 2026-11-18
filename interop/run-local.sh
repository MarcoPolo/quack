#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${TMPDIR:-/tmp}/quic-interop.XXXXXXXX")
echo "Logs and fixtures: $scratch"
relay_pid=
server_pid=
server_signal=TERM
cleanup() {
    if [[ -n $relay_pid ]]; then
        kill "$relay_pid" 2>/dev/null || true
        wait "$relay_pid" 2>/dev/null || true
    fi
    if [[ -n $server_pid ]]; then
        kill -KILL "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
peers=${INTEROP_PEERS:-/workspace/interop-peers}
quicly=$peers/quicly/build/cli
quinn=$peers/quinn-interop/quinn-interop/target/release
go build -o "$scratch/client" ./cmd/quicclient
go build -o "$scratch/server" ./cmd/quicserver
python3 interop/prepare-quic-go.py "$(go list -m -f '{{.Dir}}' github.com/quic-go/quic-go)" "$scratch"
cp go.mod "$scratch/peer.mod"
cp go.sum "$scratch/peer.sum"
go mod edit -modfile "$scratch/peer.mod" -replace "github.com/quic-go/quic-go=$scratch/quic-go-module"
go build -modfile "$scratch/peer.mod" -o "$scratch/quic-go" ./interop/peer

cases=(handshake transfer multiplexing chacha20 retry resumption zerortt keyupdate v2 http3 close transfer-lossy)
pairs=(ours:ours ours:quicly quicly:ours ours:quinn quinn:ours ours:quic-go quic-go:ours)
failed=0
printf 'date=%s commit=%s\n' "$(date -u +%FT%TZ)" "$(git rev-parse HEAD)"
printf 'quicly=%s quinn-interop=%s quinn=%s quic-go=%s\n' \
    "$(git -C "$peers/quicly" rev-parse HEAD)" \
    "$(git -C "$peers/quinn-interop" rev-parse HEAD)" \
    "0.11.4@c26e8cd2f781e2cf83aa6cac09fd051ddc25a4e8" \
    "$(go list -m -f '{{.Version}}' github.com/quic-go/quic-go)@aa265c3fc6489e3bfa8071b333be95e0e887a51d"
printf 'client -> server'; printf '\t%s' "${cases[@]}"; printf '\n'

udp_port() {
    python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

wait_for_bind() {
    local pid=$1 port=$2
    for ((attempt=0;attempt<100;attempt++)); do
        kill -0 "$pid" 2>/dev/null || return 1
        if [[ -n $(ss -Hlun "sport = :$port") ]]; then return 0; fi
        sleep .02
    done
    return 1
}

run_case() {
    local client=$1 server=$2 test=$3 dir=$scratch/$1-$2-$3
    local addr port client_port file role rc server_rc=0 count=1 length=12 size i
    local -a sizes paths urls client_cmd server_cmd priming_cmd
    priming_cmd=()
    paths=() urls=()
    case $test in
        handshake|v2|close) sizes=(1024);;
        transfer-lossy) sizes=(2097152);;
        transfer) sizes=(2097152 3145728 5242880);;
        multiplexing) sizes=(32); count=1999;;
        chacha20|keyupdate) sizes=(3145728);;
        retry) sizes=(10240);;
        resumption) sizes=(5120 10240);;
        zerortt)
            sizes=(32); count=40; length=250
            [[ $client != quicly ]] || length=244;;
        http3) sizes=(5120 10240 512000);;
    esac
    mkdir -p "$dir"/{www,downloads,certs}
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -keyout "$dir/certs/priv.key" -out "$dir/certs/cert.pem" -subj /CN=localhost \
        -addext subjectAltName=IP:127.0.0.1 >"$dir/cert.log" 2>&1 || return 1

    if [[ $test == http3 ]]; then
        for role in client server; do
            rc=0
            TESTCASE=$test ROLE=$role ./run_endpoint.sh >"$dir/$role.log" 2>&1 || rc=$?
            [[ $rc == 127 ]] || return 1
        done
        return 127
    fi

    if [[ $test == v2 && ( $client == quinn || $server == quinn || $client == quicly || $server == quicly ) ]]; then
        return 126
    fi

    port=$(udp_port)
    client_port=$port
    if [[ $test =~ ^(handshake|retry|resumption|zerortt|v2|transfer-lossy)$ ]]; then
        while [[ $client_port == "$port" ]]; do client_port=$(udp_port); done
    fi
    addr=127.0.0.1:$port
    for size in "${sizes[@]}"; do
        for ((i=0;i<count;i++)); do
            printf -v file "f%0$((length-1))d" "${#paths[@]}"
            head -c "$size" /dev/urandom >"$dir/www/$file" || return 1
            paths+=("/$file")
            urls+=("https://127.0.0.1:$client_port/$file")
        done
    done
    unset INTEROP_WAIT_CLOSE INTEROP_CHECK_CLOSE
    export TESTCASE=$test REQUESTS="${urls[*]}" INTEROP_ADDR=$addr
    export INTEROP_WWW=$dir/www INTEROP_DOWNLOADS=$dir/downloads INTEROP_CERTS=$dir/certs
    if [[ $test == close ]]; then
        if [[ $server == ours ]]; then
            export INTEROP_WAIT_CLOSE=1
        else
            export INTEROP_CHECK_CLOSE=1
        fi
        # Close is a local verification workload using one hq request.
        if [[ $server == quinn || $client == quinn ]]; then export TESTCASE=handshake; fi
    elif [[ $test == transfer-lossy && ( $client == quinn || $server == quinn ) ]]; then
        export TESTCASE=transfer
    fi
    unset QLOGDIR RUST_LOG
    if [[ $client == quic-go && $test =~ ^(retry|keyupdate)$ ]]; then
        export QLOGDIR=$dir/qlog
    fi
    if [[ $client == quinn && $test =~ ^(retry|chacha20|resumption|zerortt|keyupdate)$ ]]; then
        export RUST_LOG=quinn_proto=trace,rustls=debug
    fi
    local cert=$dir/certs/cert.pem key=$dir/certs/priv.key
    case $server in
        ours)
            server_cmd=("$scratch/server" -addr "$addr" -root "$INTEROP_WWW" -cert "$cert" -key "$key")
            [[ $test != retry ]] || server_cmd+=(-retry)
            [[ $test != chacha20 ]] || server_cmd+=(-chacha20)
            [[ $test != resumption ]] || server_cmd+=(-sessions)
            [[ $test != zerortt ]] || server_cmd+=(-early-data)
            [[ $test != close ]] || server_cmd+=(-once)
            [[ $test != v2 ]] || server_cmd+=(-v2)
            server_cmd+=(-trace);;
        quinn) server_cmd=("$quinn/server");;
        quic-go) server_cmd=("$scratch/quic-go" server);;
        quicly)
            server_cmd=("$quicly" -a hq-interop -x x25519 -x secp256r1 -c "$cert" -k "$key" -e "$dir/server.events")
            [[ $test != retry ]] || server_cmd+=(-R)
            [[ $test != chacha20 ]] || server_cmd+=(-y chacha20poly1305sha256)
            server_cmd+=(127.0.0.1 "$port");;
    esac
    case $client in
        ours)
            client_cmd=("$scratch/client" -trace -timeout 20s -ca "$cert" -out-dir "$INTEROP_DOWNLOADS")
            [[ $test != keyupdate ]] || client_cmd+=(-key-update)
            [[ $test != chacha20 ]] || client_cmd+=(-chacha20)
            [[ $test != transfer && $test != transfer-lossy ]] || client_cmd+=(-small-window)
            [[ $test != close || $server != ours ]] || client_cmd+=(-wait-close)
            if [[ $test == resumption || $test == zerortt ]]; then client_cmd+=(-session "$test"); fi
            if [[ $test == v2 ]]; then
                if [[ $server == ours ]]; then client_cmd+=(-v2); else client_cmd+=(-start-v2); fi
            fi
            client_cmd+=("${urls[@]}");;
        quinn) client_cmd=("$quinn/client");;
        quic-go) client_cmd=("$scratch/quic-go" client);;
        quicly)
            client_cmd=("$quicly" -a hq-interop -x x25519 -x secp256r1 -I 12000 -e "$dir/client.events")
            [[ $test != chacha20 ]] || client_cmd+=(-y chacha20poly1305sha256)
            [[ $test != keyupdate ]] || client_cmd+=(-K 4)
            [[ $test != close ]] || client_cmd+=(-i 60000)
            if [[ $test == transfer ]]; then client_cmd+=(-M 32768 -m 65536); fi
            if [[ $test == resumption || $test == zerortt ]]; then
                client_cmd+=(-s "$dir/session.bin")
                priming_cmd=("${client_cmd[@]}" -e "$dir/priming.events" -P "${paths[0]}" 127.0.0.1 "$client_port")
                for file in "${paths[@]:1}"; do client_cmd+=(-P "$file"); done
            else
                for file in "${paths[@]}"; do client_cmd+=(-P "$file"); done
            fi
            client_cmd+=(127.0.0.1 "$client_port");;
    esac
    server_signal=TERM
    [[ $server != quicly && $server != quic-go ]] || server_signal=INT
    (cd "$INTEROP_WWW" && exec "${server_cmd[@]}") >"$dir/server.log" 2>&1 &
    server_pid=$!
    rc=0
    if ! wait_for_bind "$server_pid" "$port"; then
        rc=1
    elif [[ $client_port != "$port" ]]; then
        local delay=0 loss=0
        [[ $test != zerortt ]] || delay=5
        [[ $test != transfer-lossy ]] || loss=2
        python3 interop/relay.py "$client_port" "$port" "$delay" "$loss" >"$dir/relay.log" 2>&1 &
        relay_pid=$!
        wait_for_bind "$relay_pid" "$client_port" || rc=1
    fi
    if ((rc == 0)); then
        (
            cd "$INTEROP_DOWNLOADS"
            if ((${#priming_cmd[@]})); then
                timeout -k 2s 25s "${priming_cmd[@]}" || exit "$?"
            fi
            exec timeout -k 2s 25s "${client_cmd[@]}"
        ) >"$dir/client.log" 2>&1 || rc=$?
    fi
    if [[ -n $relay_pid ]]; then
        kill "$relay_pid" 2>/dev/null || true
        wait "$relay_pid" 2>/dev/null || true
        relay_pid=
    fi
    local stopped=0
    if kill -"$server_signal" "$server_pid" 2>/dev/null; then stopped=1; fi
    # Put a bound on shutdown even for a stalled or incompatible peer.
    for ((i=0;i<100;i++)); do
        kill -0 "$server_pid" 2>/dev/null || break
        sleep .02
    done
    kill -KILL "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || server_rc=$?
    server_pid=
    if ((rc != 0)) || { ((server_rc != 0)) && ! [[ $server_rc == 143 && $stopped == 1 && $server_signal == TERM ]]; }; then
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
    if [[ $test == retry ]] && ! rg -q '^server Retry$' "$dir/relay.log"; then
        echo "$client -> $server $test: missing Retry packet" >&2
        return 1
    fi
    if [[ $test == zerortt ]] && ! rg -q '^client 0-RTT$' "$dir/relay.log"; then
        echo "$client -> $server $test: missing 0-RTT packets" >&2
        return 1
    fi
    if [[ $test == transfer-lossy ]] && ! rg -q '^dropped short-header' "$dir/relay.log"; then
        echo "$client -> $server $test: relay did not drop a packet" >&2
        return 1
    fi
    if [[ $test == close ]]; then
        local evidence log_file
        log_file=$dir/server.log
        local receiver=$server
        if [[ $server == ours ]]; then
            log_file=$dir/client.log
            receiver=$client
            # A successful -wait-close invocation validates the condition itself.
            [[ $receiver != ours ]] || return 0
        fi
        case $receiver in
            quicly) evidence='application close:code=0x0;reason=$';;
            quinn|quic-go) evidence='clean peer close|Application error 0x0 \(remote\)';;
        esac
        if ! rg -q "$evidence" "$log_file"; then
            echo "$client -> $server $test: peer did not report a clean close" >&2
            return 1
        fi
    fi
    python3 interop/check-evidence.py "$dir" "$client" "$server" "$test" "${#paths[@]}"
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
            126) printf '\tpeer unsupported';;
            127) printf '\tours unsupported';;
            *) printf '\tfail'; failed=1;;
        esac
    done
    printf '\n'
done
exit "$failed"

#!/bin/bash
set -euo pipefail

testcase=${TESTCASE:-handshake}
case "$testcase" in
    handshake|transfer|multiplexing|multiconnect|retry|chacha20|resumption|zerortt|keyupdate|v2) ;;
    *)
        printf 'Unsupported TESTCASE %s\n' "$testcase" >&2
        exit 127
        ;;
esac

/setup.sh

case "${ROLE:-}" in
    server)
        flags=(-addr :443 -root /www -cert /certs/cert.pem -key /certs/priv.key)
        case "$testcase" in
            retry) flags+=(-retry);;
            v2) flags+=(-v2);;
            chacha20) flags+=(-chacha20);;
            resumption) flags+=(-sessions);;
            zerortt) flags+=(-early-data);;
        esac
        exec quicserver "${flags[@]}"
        ;;
    client)
        /wait-for-it.sh sim:57832 -s -t 10
        read -r -a urls <<< "${REQUESTS:-}"
        if ((${#urls[@]} == 0)); then
            echo "REQUESTS is empty" >&2
            exit 1
        fi
        flags=(-insecure -out-dir /downloads -timeout 120s)
        case "$testcase" in
            transfer) flags+=(-small-window);;
            multiconnect) flags+=(-multiconnect -timeout 285s);;
            chacha20) flags+=(-chacha20);;
            resumption|zerortt) flags+=(-session "$testcase");;
            keyupdate) flags+=(-key-update);;
            v2) flags+=(-v2);;
        esac
        exec quicclient "${flags[@]}" "${urls[@]}"
        ;;
    *)
        echo "ROLE must be client or server" >&2
        exit 1
        ;;
esac

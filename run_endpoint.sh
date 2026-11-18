#!/bin/bash
set -euo pipefail

case "${TESTCASE:-handshake}" in
    handshake|transfer|multiplexing) ;;
    retry|chacha20|resumption|zerortt|keyupdate|ecn|v2|rebind-*|connectionmigration|http3|*)
        printf 'Unsupported TESTCASE %s\n' "${TESTCASE}" >&2
        exit 127
        ;;
esac

/setup.sh

case "${ROLE:-}" in
    server)
        exec quicserver -addr :443 -root /www -cert /certs/cert.pem -key /certs/priv.key
        ;;
    client)
        /wait-for-it.sh sim:57832 -s -t 10
        read -r -a urls <<< "${REQUESTS:-}"
        if (("${#urls[@]}" == 0)); then
            echo "REQUESTS is empty" >&2
            exit 1
        fi
        flags=(-insecure -out-dir /downloads)
        if [[ "${TESTCASE:-}" == transfer ]]; then
            flags+=(-small-window)
        fi
        exec quicclient "${flags[@]}" "${urls[@]}"
        ;;
    *)
        echo "ROLE must be client or server" >&2
        exit 1
        ;;
esac

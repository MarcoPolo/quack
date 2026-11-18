# QUIC interoperability on loopback

The results below come from local IPv4 UDP loopback only. Official quic-interop-runner verification with Docker and the ns-3 network simulator remains outstanding. Docker was unavailable on the test VM.

## Run locally

Use Linux with Go, Bash, Python 3, OpenSSL, iproute2 (`ss`), GNU coreutils and ripgrep. The runner expects the following binaries under `INTEROP_PEERS`, which defaults to `/workspace/interop-peers`.

- `quicly/build/cli`. Apply [the quicly patch](interop/patches/quicly-chacha-local.patch) and rebuild `cli` with `cmake --build quicly/build --target cli`. The CLI otherwise requires AES in the TLS offer when selecting ChaCha20. The patch lets QUIC Initial protection select AES independently.
- `quinn-interop/quinn-interop/target/release/{client,server}`. Apply [the Quinn patch](interop/patches/quinn-interop-local.patch) at its checkout root, then run `cargo build --release` in `quinn-interop/quinn-interop`. The patch adds local path and listen-address overrides and opt-in peer-close checks. Quinn 0.11.4 and quinn-proto 0.11.7 come from Cargo's registry and identify the same source commit in their crate metadata.
- The runner builds its quic-go peer from the module pin. It also builds both project commands from the checked-out sources.

```sh
interop/run-local.sh
INTEROP_PAIR=quinn:ours INTEROP_CASE=zerortt interop/run-local.sh
```

Run from a clean checkout to associate the result with its reported commit. The script leaves certificates, random files, downloads and per-case logs in the temporary directory identified in its first line. It reports a failure for transfer errors, timeouts, nonzero exit status, protocol checks that fail, or differing file bytes. The unsupported cases exercise exit 127 in both endpoint roles.

## Local checks

- Handshake uses a 1 KiB file. Transfer requests 2, 3, and 5 MiB on one connection and uses reduced starting credit where the client exposes that option. Multiplexing requests 1,999 files of 32 bytes on one connection. Retry uses a 10 KiB file and checks for a Retry packet from the server. ChaCha20 and key update use 3 MiB each. [Upstream QUIC test cases](https://github.com/quic-interop/quic-interop-runner/blob/master/testcases_quic.py)
- Resumption uses a 5 KiB priming request and a 10 KiB request on the resumed connection. 0-RTT uses 40 files of 32 bytes and checks for early packets and a resumed connection. Names are 250 characters except for the quicly client, which uses 244 to fit its `.downloaded` suffix within the filesystem limit. The relay delays server packets by 5 ms in 0-RTT runs so clients have an opportunity to transmit early data. The local harness checks that early data was exercised. The official runner additionally inspects the volume of client 1-RTT traffic.
- The client uses a ChaCha20-only TLS offer in the cipher case. The quicly and Go fixtures can also enforce this on the server. The Go CLI switch uses two toolchain-pinned `crypto/tls` symbols for the process-wide TLS 1.3 suite lists. Key-update runs check confirmation at our client when it initiates the update or log confirmation at our server with peer clients.
- The close case checks application close code zero as decoded by the receiver. The client initiates when our role is client against an external server. With our single-transfer server, the client waits for the server to initiate. Core tests separately exercise retransmission rate, simultaneous closes, silence during draining, and idle expiry. [RFC 9000 §10.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2)
- The local lossy case uses a seeded 2% drop probability for short-header datagrams in both directions and a 2 MiB file. The simulator's latency, bandwidth, queue and burst-loss model remain unverified.

Compatible v2 version negotiation is pending. HTTP/3 is outside the HQ project scope. [Upstream endpoint contract](https://github.com/quic-interop/quic-interop-runner/blob/master/quic.md)

## Recorded run

```text
Logs and fixtures: /tmp/quic-interop.YkEvPdfF
date=2026-11-18T07:22:26Z commit=a09ff07a6a09a03cde65f457689331eab1773810
quicly=e3aa7e94d31118765e712c67af638e4299fee557 quinn-interop=82c845f6e5399ef15fac217ba2799c2a233d875b quinn=0.11.4@c26e8cd2f781e2cf83aa6cac09fd051ddc25a4e8 quic-go=v0.65.0@aa265c3fc6489e3bfa8071b333be95e0e887a51d
client -> server	handshake	transfer	multiplexing	chacha20	retry	resumption	zerortt	keyupdate	v2	http3	close	transfer-lossy
ours -> ours	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
ours -> quicly	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
quicly -> ours	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
ours -> quinn	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
quinn -> ours	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
ours -> quic-go	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
quic-go -> ours	pass	pass	pass	pass	pass	pass	pass	pass	unsupported	unsupported	pass	pass
```

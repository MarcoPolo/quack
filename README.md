# QUIC in Go

A from-scratch QUIC v1 transport with a caller-driven core, Linux UDP adapter, and hq-interop file transfer. See [DESIGN.md](DESIGN.md) for the API, ownership rules, and current limits.

## Run on loopback

Generate a local certificate and put a file in the document root.

```sh
mkdir -p www
printf 'hello QUIC\n' > www/hello.txt
openssl req -x509 -newkey ed25519 -nodes -days 1 \
  -keyout key.pem -out cert.pem -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1
go run ./cmd/quicserver -addr 127.0.0.1:4433 -root ./www -cert cert.pem -key key.pem
```

In another terminal, run the client and compare the response.

```sh
go run ./cmd/quicclient -ca cert.pem -out hello.txt https://127.0.0.1:4433/hello.txt
cmp www/hello.txt hello.txt
```

Use `-out-dir` with several URLs at the same origin to download on separate streams of one connection. `-small-window` exercises receive-credit replenishment during the transfer.

## Verify

```sh
go vet ./...
go test ./...
go test -race ./...
go test -v ./quic -run TestSteadyStateAllocs
go test -v ./udp -run 'TestQuicGo|TestLinuxSocketBatch'
```

## Measure

```sh
go run ./cmd/quicbench -counter=auto -n 15
```

The harness counts instructions per isolated role, including its TLS handshake goroutine. Auto mode tries the hardware PMU, then Callgrind, then elapsed time. The benchmark covers in-memory core replay and the full loopback socket path. [Measurement scope and baseline](BENCHMARKS.md)

## Interoperability status

| Scenario | Verified status |
| --- | --- |
| In-memory handshake and 1 MiB transfer | Passed with normal delivery and injected Initial and stream loss |
| quic-go v0.65.0, both client and server roles | Passed 1 MiB byte-for-byte in both directions over UDP loopback |
| Local CLI | Passed 1 MiB with certificate verification and a separate 2/3/5 MiB multiplexed download with reduced starting receive windows |
| Linux UDP batch and offload paths | Passed mmsg, GSO/GRO, and plain fallback tests |
| Runner `handshake`, `transfer`, `multiplexing` | Endpoint dispatch implemented. Local UDP multiplexing passed with 2,000 streams on one connection and a second concurrent peer. Docker and the runner were unavailable for simulator verification |
| Retry, ChaCha20-only negotiation, resumption, 0-RTT, runner key update, ECN, v2, rebinding, migration, HTTP/3 | Endpoint returns 127. Verified exit status locally |
| quicly and Quinn | Interoperability untested |

The [runner endpoint](run_endpoint.sh) uses the simulator base image and its `/certs`, `/www`, and `/downloads` mounts. Build it with `docker build -t marco-quic:local .` in an environment with Docker. [QUIC Interop Runner endpoint contract](https://github.com/quic-interop/quic-interop-runner/blob/master/quic.md)

# quack

*“If it quacks like a quic and looks like a quic…”*

A from-scratch QUIC v1 and v2 transport with a caller-driven core, Linux UDP adapter, and hq-interop file transfer. See [DESIGN.md](DESIGN.md) for the API, ownership rules, and current limits.

Add the module to a Go project with `go get quack.marcopolo.io@latest`.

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

The server negotiates HTTP/3 or HQ. The client defaults to HQ. Pass `-h3` to download over HTTP/3.

Use `-out-dir` with several URLs at the same origin to download on separate streams of one connection. `-small-window` exercises receive-credit replenishment during the transfer. Path MTU discovery starts at a 1,200-byte UDP payload after handshake confirmation. Use `-max-udp-payload` to change the local cap or `-path-udp-payload` to override the route ceiling.

## Serve quack over HTTP/3 and HTTPS

Start the local demo on TCP and UDP port 4433. Plain HTTP is off by default.

```sh
go run ./cmd/h3web -addr 127.0.0.1:4433
curl -k --http3-only https://127.0.0.1:4433/
go run ./cmd/quicclient -h3 -insecure https://127.0.0.1:4433/
```

For production, point DNS at the server, make TCP ports 80 and 443 and UDP
port 443 reachable, and run:

```sh
go run ./cmd/h3web -addr :443 -domain quic.marcopolo.io,quack.marcopolo.io \
  -cache /var/lib/h3web/acme -ticket-keys /var/lib/h3web/ticket-keys \
  -git /srv/git/quack.git
curl --http3 https://quic.marcopolo.io/
git clone https://github.com/MarcoPolo/quack
```

Pass one domain or a comma-separated list to `-domain`. The plain HTTP listener
defaults to `:80` and handles ACME HTTP-01 challenges for every configured
domain. HTTPS redirects preserve configured hosts and use the first domain
for other requests. Use `-http` to configure the listener. The ACME cache
defaults to `./acme-cache`. The server logs the
lowercase SHA-256 fingerprint of its in-memory self-signed certificate and
uses that certificate while Let's Encrypt issuance runs in the background.
HTTPS and HTTP/3 select the issued certificate by SNI. IP access still uses the
self-signed certificate and works with `curl -k`. Supply both
`-cert cert.pem` and `-key key.pem` to use an explicit PEM pair in place of
automatic certificates. See the [h3web README](cmd/h3web/README.md) for HTTP/3
0-RTT and ticket key configuration.

Successful responses advertise HTTP/3 via `Alt-Svc` using the HTTPS port
(`h3=":443"` in production). TCP HTTPS supports HTTP/2 and HTTP/1.1.
Use `-dir ./www` to serve static files and directory indexes alongside the
landing page. The optional bare repo is served read-only over either
transport using Git dumb HTTP at `/quack.git/`.
Run `git --git-dir=/srv/git/quack.git update-server-info` after updating the repo.
GET and HEAD requests to `quack.marcopolo.io` with `?go-get=1` serve vanity
metadata on any path. The `go-import` tag points to
`https://github.com/MarcoPolo/quack`, and the `go-source` tag links to
directories and file lines on `main`. Set `-go-repo` to use a different HTTPS
repository URL for both tags.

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

The harness counts instructions per isolated role, including its TLS handshake goroutine. Auto mode uses Callgrind Ir when available and falls back to elapsed time. The benchmark covers a modeled 1,500-byte IP path, typical loopback with a 1,452-byte UDP cap, and jumbo loopback with a 9,000-byte UDP cap. [Measurement scope and baseline](BENCHMARKS.md)

## Interoperability status

Run `interop/run-local.sh` on Linux with the local peers described in [INTEROP.md](INTEROP.md). All 73 applicable local cases passed with bounded stream windows. The table below covers the local fixtures. The [official runner results](INTEROP.md#official-runner-results-at-baebf37) combine the full matrix at `932b6ba` with targeted reruns at `baebf37`. The remaining failures are Quinn client v2 negotiation, IPv6 with quicly in both roles, and a truncated amplification-limit capture with a quic-go client.

| client → server | handshake | transfer | multiplexing | chacha20 | retry | resumption | zerortt | keyupdate | v2 | http3 | close | transfer-lossy |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ours → ours | pass | pass | pass | pass | pass | pass | pass | pass | pass | ours unsupported | pass | pass |
| ours → quicly | pass | pass | pass | pass | pass | pass | pass | pass | peer unsupported | ours unsupported | pass | pass |
| quicly → ours | pass | pass | pass | pass | pass | pass | pass | pass | peer unsupported | ours unsupported | pass | pass |
| ours → quinn | pass | pass | pass | pass | pass | pass | pass | pass | peer unsupported | ours unsupported | pass | pass |
| quinn → ours | pass | pass | pass | pass | pass | pass | pass | pass | peer unsupported | ours unsupported | pass | pass |
| ours → quic-go | pass | pass | pass | pass | pass | pass | pass | pass | pass | ours unsupported | pass | pass |
| quic-go → ours | pass | pass | pass | pass | pass | pass | pass | pass | pass | ours unsupported | pass | pass |

The v2 column covers a compatible v1-to-v2 switch between our endpoints and direct v2 in both quic-go fixture directions.

The [runner endpoint](run_endpoint.sh) uses the simulator base image and its `/certs`, `/www`, `/downloads`, and `/logs` mounts. Build it with `sudo docker build -t quack:local .` in an environment with Docker. [QUIC Interop Runner endpoint contract](https://github.com/quic-interop/quic-interop-runner/blob/master/quic.md)

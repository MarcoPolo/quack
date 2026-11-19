# Simulated QUIC networks

The tests in `internal/simtest` run the UDP adapter and HQ responder over Marco Polo's simnet with Go's `testing/synctest`. The dependency is test-only and `v0.0.7` is the tag for commit `894f1dfdd9c0d3baf846ccdde668b544d6002c27`. The test clock advances when goroutines are blocked, so seconds of network activity can run in milliseconds of wall time. Simultaneous events can yield different flow ordering under the Go scheduler.

Each endpoint has independent uplink and downlink FQ-CoDel queues and rate limiters. The default FQ-CoDel setting uses 128 hash buckets. A single bucket puts competing packets into the same CoDel queue. Link rates count UDP payload bytes and the token bucket burst equals the configured MTU, which defaults to 1,500. The router adds one-way latency with a per-packet callback. The test topology puts the bottleneck on the server uplink and provisions the other directions at 1 Gbit/s.

The harness adapts two details in the pinned dependency.

- `SimConn` returns a plain sentinel for deadline expiry. The wrapper translates it to `os.ErrDeadlineExceeded` so both transport drivers see a socket timeout.
- The link driver uses MTU as the token bucket burst and queue quantum. Oversized writes are not rejected ahead of token reservation. A reservation for more than the burst is invalid and can leave the driver waiting on its pending packet. The MTU tests silently discard those writes before the queue. They subtract 28 bytes from IPv4 MTU for the IP and UDP headers. The mid-transfer case changes the effective path ceiling in both directions and retains the original rate limiter.

The impairment wrappers generate independent seeded drops for client and server and a 12-datagram server loss burst. The reordering test adds a 7 ms delay on every 23rd server datagram. Rebinding switches the client socket after one-quarter of the response and observes the server move from probing to a fully validated path at the new tuple before FIN. Simnet supports adding the new endpoint after startup. Its standalone `SimpleFirewallRouter` is separate from the private latency router inside `Simnet`.

The `udp` adapter still selects the native UDP socket path for `*net.UDPConn` and uses `ReadFrom` and `WriteTo` for the simulation. The generic adapter passes through existing `*net.UDPAddr` reads and caches immutable write addresses for active peers. A warmed alternating-peer test measures zero adapter allocations. Simnet itself copies payloads into new packets.

## Download results

Every transfer checks response length and SHA-256. Goodput is application bytes divided by simulated time from connection start to response FIN. The handshake bound is three RTTs plus serialization time for four 1,500-byte datagrams at the bottleneck.

| Test | Link | Workload | Result | Goodput (Mbit/s) |
| --- | --- | --- | --- | ---: |
| Handshake | 1 Mbit/s, 10 ms | 1 MiB | Confirmed at 31.76 ms | 0.969 |
| Handshake | 10 Mbit/s, 30 ms | 1 MiB | Confirmed at 61.18 ms | 8.404 |
| Handshake | 100 Mbit/s, 100 ms | 1 MiB | Confirmed at 200.12 ms | 9.104 |
| Capacity | 10 Mbit/s, 30 ms | 10 MiB | 93.9% utilization, 90% floor | 9.391 |
| Capacity | 50 Mbit/s, 30 ms | 10 MiB | 86.7% utilization, 75% floor | 43.346 |
| Capacity | 10 Mbit/s, 100 ms | 10 MiB | 85.4% utilization, 75% floor | 8.543 |
| Capacity | 50 Mbit/s, 100 ms | 10 MiB | 59.6% utilization, 55% floor | 29.820 |
| Seeded loss, 1% | 10 Mbit/s, 30 ms | 1 MiB | 3 server and 4 client drops | 7.625 |
| Seeded loss, 5% | 10 Mbit/s, 30 ms | 1 MiB | 38 server and 16 client drops | 2.169 |
| Burst loss | 10 Mbit/s, 30 ms | 1 MiB | 12 consecutive server drops | 8.404 |
| Reordering | 10 Mbit/s, 30 ms | 1 MiB | 190 datagrams overtake earlier ones, 2 CUBIC undos | 8.393 |
| Port rebind | 10 Mbit/s, 30 ms | 2 MiB | Validated 76.16 ms after switch | 8.646 |
| IP rebind | 10 Mbit/s, 30 ms | 2 MiB | Validated 76.16 ms after switch | 8.615 |
| 1,280 IP MTU | 10 Mbit/s, 30 ms | 10 MiB | Both sides discovered 1,248 bytes | 9.336 |
| 1,400 IP MTU | 10 Mbit/s, 30 ms | 10 MiB | Both sides discovered 1,368 bytes | 9.380 |
| 1,500 to 1,280 IP MTU | 10 Mbit/s, 30 ms | 10 MiB | Server fell from 1,452 to 1,200 and rediscovered 1,248 bytes | 8.873 |

The 50 Mbit/s, 100 ms path has a 625 kB bandwidth-delay product. With only 10 MiB to send, the 300 ms to first response data and the slow-start ramp take a substantial share of the transfer. The threshold covers this finite transfer. A 1 MiB transfer at 100 Mbit/s and 100 ms is primarily a handshake and startup measurement.

The MTU checks allow seven bytes of search granularity below the path payload ceiling. After the MTU shrink, the server has near-full-sized data in flight to trigger black-hole detection. The client's ACKs fit the reduced path and its outbound PLPMTU can remain at 1,452.

## Reordering

Each pairing downloads 1 MiB over the same 10 Mbit/s bottleneck and 30 ms base RTT. The reordered run adds 7 ms to every 23rd server datagram. The baseline uses constant latency. The comparison uses quic-go v0.65.0 and the same SimConn link for all pairings. Goodput is the median of ten runs in Mbit/s. The before revision, `8812f28`, includes the comparison tests and counters with the original recovery behavior. The after revision is `39eb37f`.

| Server → client | Baseline before | Reordered before | Baseline after | Reordered after |
| --- | ---: | ---: | ---: | ---: |
| m-quic → m-quic | 8.404 | 1.878 | 8.404 | 8.393 |
| quic-go → quic-go | 9.011 | 8.907 | 9.015 | 8.907 |
| quic-go → m-quic | 8.723 | 8.619 | 8.727 | 8.619 |
| m-quic → quic-go | 8.675 | 2.285 | 8.675 | 8.692 |

The counters cover the m-quic sender. A spurious loss is a tracked lost packet that the peer later acknowledges. Congestion events count CUBIC loss reductions, including reductions later undone. The m-quic clients recorded zero for all three counters.

| Server → client | Link | Spurious losses before → after | Congestion events before → after | Undos before → after |
| --- | --- | ---: | ---: | ---: |
| m-quic → m-quic | Baseline | 0 → 0 | 5 → 5 | 0 → 0 |
| m-quic → m-quic | Reordered | 29 → 3 | 28 → 7 | 0 → 2 |
| m-quic → quic-go | Baseline | 0 → 0 | 5 → 5 | 0 → 0 |
| m-quic → quic-go | Reordered | 23 → 3 | 22 → 8 | 0 → 3 |

With m-quic on both ends, the higher sending rate gives more datagrams an opportunity to overtake a delayed one. The count rises from 54 to 190 while goodput recovers to within 0.2% of baseline. The test requires at least 7 Mbit/s and a CUBIC undo for the reordered m-quic self-pair. quic-go pairings verify transfer completion and SHA-256.

m-quic adapts its packet and time thresholds on late ACKs and restores the last CUBIC reduction when all losses in that event prove spurious. Persistent congestion, a PLPMTU change, an IP change, or an increase in reported CE invalidates the saved state. [RFC 9002 §§6.1–6.1.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1) · [RFC 9002 §7.6](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6) · [RFC 9438 §4.9](https://www.rfc-editor.org/rfc/rfc9438.html#section-4.9)

| Loss-only scenario | Goodput before → after (Mbit/s) | Server / client drops | Server congestion events | Server undos |
| --- | ---: | ---: | ---: | ---: |
| Seeded loss, 1% | 7.625 → 7.625 | 3 / 4 | 5 | 0 |
| Seeded loss, 5% | 2.169 → 2.169 | 38 / 16 | 24 | 0 |
| Burst loss | 8.404 → 8.404 | 12 / 0 | 5 | 0 |

## Competition

Two independent HQ connections each download the same 10 MiB fixture over one 10 Mbit/s server uplink with 30 ms base RTT. The mixed case demultiplexes ingress by client address while both servers write to the same physical SimConn. The two m-quic flows start together. Mixed and quic-go baseline flows start 500 ms apart. The sampled goodput uses response bytes delivered between simulated seconds 2 and 8 while both downloads are still active.

The table reports the median per-flow goodput and the observed share and JFI ranges over 20 runs. Flow A starts first in the staggered cases.

| Flow A / B | Queue | A / B goodput (Mbit/s) | A share | Jain index |
| --- | --- | ---: | ---: | ---: |
| m-quic / m-quic | Shared CoDel | 5.066 / 4.635 | 47.8–52.2% | 0.998 |
| m-quic / m-quic | Default FQ-CoDel | 4.871 / 4.871 | 49.5–50.5% | 1.000 |
| m-quic / quic-go | Shared CoDel | 4.514 / 5.192 | 41.1–49.8% | 0.970–1.000 |
| quic-go / m-quic | Shared CoDel | 5.070 / 4.656 | 51.4–57.5% | 0.978–0.999 |
| quic-go / quic-go | Shared CoDel | 4.861 / 4.849 | 47.9–53.6% | 0.995–1.000 |

The shared queue and default FQ-CoDel cases each enforce Jain's fairness index of at least 0.90. Every case checks per-flow progress and at least 7 Mbit/s aggregate goodput. Median m-quic goodput share was 46.5% when it started first and 47.9% when quic-go started first.

Both peers use CUBIC with a 0.7 multiplicative decrease and acknowledge every two eliciting packets in normal established traffic. The m-quic 1 MiB receive window and quic-go's initial 512 KiB stream window both exceed this link's 37.5 kB bandwidth-delay product. Pacing differs during startup. quic-go allows twice its estimated rate in slow start, while m-quic uses a 1.25 multiplier where its pacer is active and uses the ACK clock where the packet interval falls below its pacing quantum. These settings can affect the queue during startup. The measured share differences do not isolate a pacing or recovery defect, and the tests did not identify a transport behavior bug requiring a core fix. The new path-validation accessor exposes existing state for server reports.

## Verification

Use `go test -count=20 -run '^TestName$' ./internal/simtest` and `go test -race -count=3 -run '^TestName$' ./internal/simtest`, replacing `TestName` with a group below. Wall times include the Go command and test startup.

| Test group | Repetitions | Wall time | Race repetitions | Race wall time |
| --- | ---: | ---: | ---: | ---: |
| `TestHandshake` | 20/20 | 1.28 s | 3/3 | 3.01 s |
| `TestCapacity` | 20/20 | 9.95 s | 3/3 | 12.47 s |
| `TestImpairment` | 20/20 | 1.72 s | 3/3 | 2.64 s |
| `TestCompetition` | 20/20 | 24.77 s | 3/3 | 34.47 s |
| `TestRebinding` | 20/20 | 1.51 s | 3/3 | 2.64 s |
| `TestMTU` | 20/20 | 7.56 s | 3/3 | 10.94 s |

`go build ./...`, `go vet ./...`, `go test ./...`, `go test -race ./...` and the explicit `Alloc` tests passed. Docker and the interop runner were skipped as requested.

Callgrind medians from `go run ./cmd/quicbench -counter=auto -n 15` are in instructions per downloaded byte. The final run was made after the test jobs finished.

| Path | Base `debae72` | Final |
| --- | ---: | ---: |
| Memory | 8.376 | 8.370 |
| Loopback | 9.914 | 9.848 |
| Loopback jumbo | 7.221 | 7.219 |

A run concurrent with test jobs measured 7.448 for jumbo and observed final server PLPMTUs ranging from 1,200 to 9,000. In the final run both endpoints finished at 9,000 in all 15 jumbo samples.

### Reordering verification

`go test ./...`, `go test -race ./...`, `go vet ./...`, and `go test ./... -run Alloc -count=1 -v` passed. Established send/receive and loss/retransmit cycles still reported zero allocations. The full simtest suite passed ten repetitions. The local socket matrix at `39eb37f` passed all 73 supported cells, with four peer-unsupported and seven project-unsupported cells.

The statically built `quicbench -counter=callgrind -n 15` reports median total download instructions per byte below.

| Path | Before `359c518` | After `39eb37f` |
| --- | ---: | ---: |
| Memory | 8.367 | 8.367 |
| Loopback | 10.120 | 9.910 |
| Loopback jumbo | 7.488 | 7.485 |

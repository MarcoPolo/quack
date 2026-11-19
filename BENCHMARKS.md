# QUIC instruction baseline

The harness reports the median and minimum for each role and phase. Download totals sum the sides within each iteration before calculating the statistics. Download instructions per byte divide the median by 1,048,576. The elapsed-time backend reports nanoseconds with no per-byte instruction column value.

The official runner, 10 MiB loopback at `932b6ba`, and 1 MiB Callgrind summaries below report development box results.

## Cross-VM (GCP)

The full `bench/crossvm.sh` matrix ran on 2026-11-19 with two otherwise idle
GCP `n2-standard-4` VMs in `us-west1-b`, both on Ubuntu 24.04 with kernel
`7.0.0-1017-gcp` and `virtio_net`. The server was `m-quic-bench-2`
(`10.138.0.6`) and the client was `m-quic-bench` (`10.138.0.2`), using internal
IPv4 addresses. The 1,460-byte VPC MTU gave m-quic a 1,432-byte PLPMTU.
Software GSO and GRO were enabled, ECN was on, and the VMs used `fq_codel`.
At runtime, `net.core.rmem_max` and `net.core.wmem_max` were both 16 MiB.
m-quic requested its library-default 7 MiB for each UDP socket buffer, and
Linux reported 14 MiB for each.

m-quic was at `ad4930b` and `go.mod` pinned quic-go at `v0.65.0`. The
upstream quicly build was `e3aa7e94` with picotls `4b8e871`, Release
(`-O3 -DNDEBUG`), fusion enabled, and OpenSSL 3.0.13. Both quicly endpoints used
`-G -b 7340032 -a hq-interop`.

### Findings

- In 1 GiB same-implementation transfers, median goodput was 4.63 Gbit/s for
  m-quic, 5.44 for quicly, and 2.92 for quic-go. Server CPU was about
  2.0 s/GiB for m-quic, 1.08 for quicly, and 4.63 for quic-go. Client CPU was
  about 1.7 s/GiB for m-quic, 1.44 for quicly, and 6.0 for quic-go.
- With the m-quic client, median handshake latency was 4.0 ms against m-quic,
  3.0 ms against quicly, and 3.5 ms against quic-go. Across clients, the
  m-quic server median was 1.0–1.4 ms higher than the quicly server median
  and 0–0.5 ms higher than the quic-go server median.
- Marco judged m-quic versus quicly “close enough”. No further CPU work is
  planned for now.

### Transfer results

Each row summarizes five transfers. Goodput statistics are in Gbit/s and use
population standard deviation. CPU is in seconds per GiB, with user/system
seconds in parentheses. The quicly CPU measurements come from child-process
rusage. UDP error counts are host-wide receive/send buffer error deltas,
summed across IPv4 and IPv6. At 1 MiB, connection setup and process startup
dominate goodput. The harness launches a quicly client CLI process for each
transfer.

| Client → server | Size | Median | Min | Max | Stddev | Client CPU (u/s) | Server CPU (u/s) | Client UDP errors (r/s) | Server UDP errors (r/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| m-quic → m-quic | 1 MiB | 0.921 | 0.660 | 1.053 | 0.128 | 5.705 (3.007/2.697) | 4.270 (1.970/2.300) | 0/0 | 0/0 |
| m-quic → m-quic | 100 MiB | 4.221 | 3.200 | 5.025 | 0.589 | 1.772 (1.116/0.656) | 2.220 (1.044/1.177) | 0/0 | 0/0 |
| m-quic → m-quic | 1 GiB | 4.634 | 4.411 | 4.805 | 0.134 | 1.678 (1.026/0.652) | 2.007 (0.965/1.041) | 0/0 | 0/0 |
| quicly → m-quic | 1 MiB | 0.784 | 0.534 | 0.956 | 0.150 | 6.656 (4.896/1.760) | 3.156 (1.444/1.712) | 0/0 | 0/0 |
| quicly → m-quic | 100 MiB | 4.557 | 3.370 | 4.677 | 0.494 | 1.583 (0.739/0.843) | 1.365 (0.615/0.750) | 0/0 | 0/0 |
| quicly → m-quic | 1 GiB | 4.163 | 3.410 | 4.813 | 0.605 | 1.676 (0.776/0.901) | 1.355 (0.694/0.662) | 0/0 | 0/0 |
| quic-go → m-quic | 1 MiB | 0.978 | 0.915 | 1.047 | 0.051 | 8.789 (4.229/4.560) | 4.019 (2.474/1.545) | 0/0 | 0/0 |
| quic-go → m-quic | 100 MiB | 2.819 | 2.643 | 3.006 | 0.124 | 6.043 (3.119/2.924) | 2.195 (1.240/0.955) | 0/0 | 0/0 |
| quic-go → m-quic | 1 GiB | 2.922 | 2.819 | 2.939 | 0.043 | 5.922 (3.096/2.826) | 2.000 (1.064/0.936) | 0/0 | 0/0 |
| m-quic → quicly | 1 MiB | 1.249 | 1.117 | 1.633 | 0.196 | 7.074 (2.666/4.407) | 3.277 (2.070/1.207) | 0/0 | 0/0 |
| m-quic → quicly | 100 MiB | 4.255 | 4.167 | 6.241 | 0.827 | 1.667 (0.907/0.760) | 1.541 (0.668/0.873) | 0/0 | 0/0 |
| m-quic → quicly | 1 GiB | 4.417 | 4.375 | 5.419 | 0.403 | 1.732 (0.999/0.734) | 1.746 (0.754/0.993) | 0/0 | 0/0 |
| quicly → quicly | 1 MiB | 1.047 | 0.964 | 1.161 | 0.064 | 6.094 (3.228/2.866) | 3.173 (2.538/0.634) | 0/0 | 0/0 |
| quicly → quicly | 100 MiB | 3.536 | 3.331 | 4.008 | 0.229 | 2.195 (1.099/1.096) | 1.171 (0.549/0.621) | 0/0 | 0/0 |
| quicly → quicly | 1 GiB | 5.443 | 5.345 | 5.561 | 0.081 | 1.440 (0.602/0.838) | 1.077 (0.440/0.637) | 0/0 | 0/0 |
| quic-go → quicly | 1 MiB | 1.255 | 0.911 | 1.367 | 0.158 | 8.823 (4.259/4.564) | 3.622 (2.213/1.408) | 0/0 | 0/0 |
| quic-go → quicly | 100 MiB | 3.045 | 2.986 | 3.147 | 0.064 | 5.686 (2.924/2.762) | 1.474 (0.630/0.844) | 0/0 | 0/0 |
| quic-go → quicly | 1 GiB | 3.040 | 2.926 | 3.068 | 0.052 | 5.793 (3.046/2.747) | 1.314 (0.497/0.818) | 0/0 | 0/0 |
| m-quic → quic-go | 1 MiB | 1.091 | 0.906 | 1.202 | 0.097 | 5.417 (3.868/1.549) | 8.723 (4.994/3.729) | 0/0 | 0/0 |
| m-quic → quic-go | 100 MiB | 3.776 | 3.753 | 3.796 | 0.015 | 1.773 (1.026/0.747) | 4.332 (2.636/1.696) | 0/0 | 0/0 |
| m-quic → quic-go | 1 GiB | 3.899 | 3.872 | 3.913 | 0.014 | 1.623 (0.949/0.674) | 4.256 (2.642/1.614) | 0/0 | 0/0 |
| quicly → quic-go | 1 MiB | 0.925 | 0.871 | 0.946 | 0.028 | 5.896 (3.072/2.824) | 8.084 (5.087/2.997) | 0/0 | 0/0 |
| quicly → quic-go | 100 MiB | 4.166 | 3.505 | 4.234 | 0.269 | 1.563 (0.694/0.869) | 3.857 (2.327/1.530) | 0/0 | 0/0 |
| quicly → quic-go | 1 GiB | 3.834 | 3.706 | 4.065 | 0.143 | 1.748 (0.752/0.995) | 3.864 (2.366/1.498) | 0/0 | 0/0 |
| quic-go → quic-go | 1 MiB | 1.108 | 0.936 | 1.131 | 0.071 | 9.658 (4.078/5.581) | 8.936 (5.592/3.344) | 0/0 | 0/0 |
| quic-go → quic-go | 100 MiB | 2.787 | 2.628 | 2.788 | 0.062 | 6.362 (3.091/3.271) | 4.785 (2.921/1.864) | 0/0 | 0/0 |
| quic-go → quic-go | 1 GiB | 2.923 | 2.892 | 2.948 | 0.020 | 5.990 (2.931/3.059) | 4.629 (2.803/1.826) | 0/0 | 0/0 |

### Handshake results

Each row summarizes 500 sequential connections. P90 and P99 use nearest
rank. Both VMs recorded zero UDP buffer errors during these workloads.
The harness launches and reaps a quicly CLI process for every connection.
That overhead makes quicly's 7–28 conns/s unsuitable for direct comparison
with the in-process m-quic and quic-go client rates. The quicly trace
timestamps have 1 ms resolution.

| Client → server | Median (ms) | P90 (ms) | P99 (ms) | Conns/s |
| --- | ---: | ---: | ---: | ---: |
| m-quic → m-quic | 3.989 | 4.732 | 5.549 | 207.0 |
| quicly → m-quic | 3.000 | 4.000 | 4.000 | 28.0 |
| quic-go → m-quic | 3.375 | 3.807 | 4.259 | 248.3 |
| m-quic → quicly | 3.022 | 3.414 | 3.825 | 279.7 |
| quicly → quicly | 2.000 | 2.000 | 2.000 | 8.1 |
| quic-go → quicly | 2.009 | 2.224 | 2.623 | 426.7 |
| m-quic → quic-go | 3.517 | 4.104 | 4.709 | 230.6 |
| quicly → quic-go | 3.000 | 4.000 | 4.000 | 7.0 |
| quic-go → quic-go | 3.051 | 3.672 | 4.101 | 271.6 |

### Running the matrix

Build a Linux binary from the coordinator. Use `local` for a local endpoint
and an SSH destination for a remote endpoint. Both endpoints need `nstat`
from iproute2. On m-quic-bench-2, the full matrix command is

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o quicbenchnet ./cmd/quicbenchnet
QUICBENCHNET_PORT=44331 \
QUICLY_SERVER_BIN="$HOME/work/quicly-upstream/build/cli" \
QUICLY_CLIENT_BIN=/tmp/quicly-cli \
QUICBENCHNET_CERT="$HOME/work/quicly-upstream/t/assets/server.crt" \
QUICBENCHNET_KEY="$HOME/work/quicly-upstream/t/assets/server.key" \
bench/crossvm.sh local box@10.138.0.2 10.138.0.6
```

The matrix runs all nine ordered pairings of m-quic, quicly, and quic-go.
Each pair runs five transfers each at 1 MiB, 100 MiB, and 1 GiB, followed
by 500 sequential handshake connections. Each workload gets a fresh listener,
and the script stops it before starting the next workload.

- `QUICBENCHNET_PAIRS` accepts a space-separated list of `client:server` pairs,
  such as `m-quic:quicly quicly:m-quic`.
- `QUICBENCHNET_SIZES` selects any of `1MiB 100MiB 1GiB`. Set it to an empty
  string for handshake-only runs. `QUICBENCHNET_RUNS` sets the transfer count
  per size, and `QUICBENCHNET_HANDSHAKES=0` disables the handshake workload.
- `QUICBENCHNET_BIN` selects the prebuilt Go binary. `QUICBENCHNET_PORT` and
  `QUICBENCHNET_PHASE_TIMEOUT` default to 44330 and 630 seconds.
- The quicly endpoints use `QUICLY_SERVER_BIN` and `QUICLY_CLIENT_BIN`.
  Each falls back to `QUICLY_BIN`, then to `quicly-cli` on the endpoint's PATH.
  The reference CLI supports IPv4. The optional local PEM files
  `QUICBENCHNET_CERT` and `QUICBENCHNET_KEY` are staged on the server.
  With neither set, the benchmark generates a P-256 certificate.

The result directory contains `matrix.tsv`, JSON lines, stderr logs, and
absolute `nstat` snapshots for both endpoints before and after each workload.
The JSON summaries also include population variance. Concurrent host
activity can contribute to the UDP counters.

On the server VM, this run's artifacts are in
`~/work/quic/quicbenchnet-results.lzntLHmM/` and the console summary is in
`~/work/logs/matrix-ad4930b.log`.

### Protocol and measurements

All pairings use ALPN `hq-interop` and a single `GET /N\r\n` request with
a stream FIN. The two Go servers generate zero-filled responses and quicly
generates text. Clients use benchmark TLS without peer verification.

The Go clients measure wall time and process CPU from dial through response
FIN, counting the delivered bytes. Go servers measure process CPU from
acceptance to peer close. m-quic starts when the UDP driver first observes the
accepted connection after Initial processing. quic-go starts in the transport's
connection context callback. CPU summaries use the median user and system
times for these connection samples. Their JSON records also expose the
effective socket buffer sizes, ECN receive setting, PMTUD mode and UDP payload
ceiling. m-quic reports the observed PLPMTU.

The quicly server's ready record and each quicly client sample record the
exact child arguments in `argv`.

```text
cli -G -b 7340032 -a hq-interop -c CERT -k KEY --sockfd 3 IP PORT
cli -G -b 7340032 -a hq-interop -O -p /N IP PORT
cli -G -b 7340032 -a hq-interop -e /dev/fd/3 -O -p /1 IP PORT
```

The quicly client measures wall time from just before launch to receipt of
the CLI's request-complete stats line on stderr. The line is emitted when
the stream is gone, before connection shutdown. With `-O`, the client
uses the requested byte count after a successful completion and checks for
connection and stream errors. Its user and system CPU come from the child
process's wait rusage and include startup and shutdown. The quicly server
emits a connection record for each clean peer close and a `server_summary`
with child rusage on shutdown. Its CPU seconds per GiB use the whole listener's
CPU divided by the workload's transferred GiB. This includes startup and
shutdown and gives an aggregate for the workload. Go server samples provide
per-connection CPU.

Handshake mode downloads one byte on each fresh connection. Latency ends
at m-quic's QUIC confirmation, quic-go's TLS completion, or quicly's QUIC
confirmation. The quicly handshake client reads `handshake-confirmed-msec`
from its temporary event trace. Transfer runs leave the quicly trace
disabled and omit its handshake time.

For direct runs, choose `-impl quicly` and set `-quicly-bin` or
`QUICLY_BIN` on each endpoint. Enable the optional loopback pairings with
`QUICLY_BIN="$HOME/work/quicly-upstream/build/cli" go test ./cmd/quicbenchnet -run TestLoopback`.

### Sender bottleneck (cross-VM)

The full matrix above supersedes these interim measurements. This sender
bottleneck investigation used 1 GiB HQ downloads on 2026-11-19 from
`10.138.0.6:4433` to `10.138.0.2` over IPv4 with a 1,460-byte link MTU.
CPU seconds below are per GiB, with user and system medians shown separately.

| Pair and socket setup | Runs | Median Gbit/s | Client CPU | Server CPU |
| --- | ---: | ---: | ---: | ---: |
| m-quic, old OS defaults | — | 1.94 | ~46–47% utilization | ~46–47% utilization |
| m-quic, library buffer change alone | 5 | 4.50 | 0.97 + 0.76 s | 1.01 + 0.98 s |
| m-quic, library defaults with diagnostics and recovery fix | 10 | 4.07 | 1.05 + 0.87 s | 1.04 + 0.99 s |
| quic-go v0.65.0, library defaults | 5 | 2.90 | 2.90 + 2.86 s | 2.88 + 1.78 s |

The old ~208 KiB UDP buffers left the sender waiting on `EAGAIN` and
dropped packets at the receiver. A baseline transfer logged 5,274 send-buffer
errors and 95 receive-buffer errors. With the library's 7 MiB requests, Linux
reported 14 MiB for both buffers on both VMs. The two final five-run batches
used the library defaults and had zero new
`UdpSndbufErrors`, `UdpRcvbufErrors`, and `IpOutDiscards` on either VM.

The final server medians were 27.5 datagrams per successful GSO batch, zero
send `EAGAIN` waits, 17,138 declared losses, 11,014 losses later ACKed,
94 congestion events, and 54.5 congestion undos. The sender spent 1.69 s
cwnd-limited, 308 ms packet-tracking-limited, 192 ms flow-control-limited,
11 ms app-limited, and 0 ms pacer-limited, using the send loop's timestamps.
Median peaks were 19.6 MiB cwnd and 710 KiB in flight. Both endpoints recorded
zero `DATA_BLOCKED` and `STREAM_DATA_BLOCKED` frames. The client's sender
was app-limited after sending the request.

An early batch hit a transport internal error. Final runs reached 685 queued
retransmissions, exceeding the former 512-entry limit. The queue now holds
1,024 entries and all ten final transfers completed. The congestion window
was the dominant recorded limit amid frequent late ACKs. A trial raising the
adaptive packet reordering cap from 12 to 32 yielded 4.39 Gbit/s versus
4.50 Gbit/s in its reference batch, so the cap remains 12.

## Official runner goodput

Image `932b6ba`. G is goodput and C is goodput with competing TCP CUBIC traffic. Each value is the mean ± sample standard deviation of five runs, in kbps.

| Client | m-quic server, G / C | quic-go server, G / C |
| --- | --- | --- |
| m-quic | 9468 (± 0) / 3998 (± 170) | 9478 (± 8) / 4473 (± 200) |
| quic-go | 9008 (± 78) / 3653 (± 202) | 9547 (± 18) / 4711 (± 340) |

The pre-fix m-quic self-pair at approximately `2a542eb` recorded G 4271 (± 9) kbps and C 2437 (± 37) kbps. Source logs are `qir/head-932b6ba-meas.txt` and `qir/final-srv.txt` under `/workspace/quic-logs`.

## 10 MiB loopback at 932b6ba

The run began on November 18, 2026 at 11:07:49 PST. Other workloads kept the host load average around 5. Native results are medians of 15 transfers. Callgrind reports transfer-window instructions per byte for each endpoint.

| Client → server | Wall time (ms) | Transfer time (ms) | Wall goodput (Mbit/s) | Client Ir/byte | Server Ir/byte |
| --- | ---: | ---: | ---: | ---: | ---: |
| m-quic → m-quic | 21.402 | 19.677 | 3919.515 | 4.655 | 4.779 |
| quic-go → quic-go | 36.705 | 35.293 | 2285.399 | 8.553 | 8.512 |
| m-quic → quic-go | 31.811 | 29.875 | 2637.014 | 4.802 | 8.447 |
| quic-go → m-quic | 54.456 | 52.800 | 1540.447 | 7.996 | 4.861 |

Source log `/workspace/quic-logs/transfer10m-932b6ba.txt`.

## 1 MiB Callgrind

Median total download instructions per byte over 15 iterations. Each before/after pair comes from its own benchmark run.

| Run | Loopback | In memory | Jumbo loopback |
| --- | ---: | ---: | ---: |
| `932b6ba` verification | 9.931 | 8.431 | 7.186 |
| `932b6ba` → `8ebd408` | 10.013 → 9.909 | 8.432 → 8.413 | 7.276 → 7.231 |
| `b93c93c` → `6317370` | 9.963 → 9.907 | 8.399 → 8.433 | 7.268 → 7.270 |
| `832b264` → `94b06d8` | 10.105 → 9.981 | 8.422 → 8.361 | 7.270 → 7.004 |

Sources under `/workspace/quic-logs` are `verify-quicbench-932b6ba.txt`, `run11-last.md`, `run12-last.md`, and `run13-last.md`.

## GCP n2-standard-4

Measured on a Google Cloud n2-standard-4 VM in `us-west1-b` with 4 vCPUs, 15 GB RAM, Ubuntu 24.04, and Linux 7.0.0-1017-gcp. The VM used Go 1.27.3 and Docker 29.1.3, with Valgrind 3.22.0 from Ubuntu packages. Hardware performance counters were unavailable, so the instruction metric is Callgrind Ir. The GCP VM ran without competing workloads. The development box was an 8-vCPU VM with a load average around 4–5 from other work.

The 1 MiB and 10 MiB comparisons use baseline commit `359c518` on both hosts, before the reordering work. The runner compares the GCP `359c518` image with the development box's `932b6ba` image from [Official runner goodput](#official-runner-goodput).

### 1 MiB Callgrind

Medians from `quicbench -counter=callgrind -n 15`. The GCP baseline log also records successful `go vet` and `go test` runs.

| Metric | GCP VM | Development box |
| --- | ---: | ---: |
| In-memory handshake, client Ir | 3,197,684 | 3,194,395 |
| In-memory handshake, server Ir | 2,697,045 | 2,696,541 |
| Loopback handshake, client Ir | 3,397,747 | 3,392,204 |
| Loopback handshake, server Ir | 3,017,408 | 3,017,030 |
| Jumbo loopback handshake, client Ir | 3,421,389 | 3,402,180 |
| Jumbo loopback handshake, server Ir | 2,998,197 | 3,000,708 |
| Loopback download, client Ir/byte | 5.066 | 5.043 |
| Loopback download, server Ir/byte | 4.929 | 4.902 |
| Loopback download, total Ir/byte | 9.932 | 9.944 |
| In-memory download, total Ir | 8,756,758 | 8,792,743 |
| In-memory download, total Ir/byte | 8.351 | 8.385 |
| Jumbo loopback download, total Ir | 7,807,843 | 7,688,208 |
| Jumbo loopback download, total Ir/byte | 7.446 | 7.332 |

### 10 MiB loopback

Native wall goodput is the median of 15 transfers from `bench/transfer10m.sh`. The instruction columns are Callgrind transfer-window Ir/byte.

| Client → server | GCP wall goodput (Mbit/s) | Development box wall goodput (Mbit/s) | GCP client Ir/byte | Development box client Ir/byte | GCP server Ir/byte | Development box server Ir/byte |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| m-quic → m-quic | 3728.583 | 5081.523 | 4.527 | 4.530 | 4.479 | 4.483 |
| quic-go → quic-go | 2445.985 | 3411.954 | 8.357 | 8.365 | 8.384 | 8.288 |
| m-quic → quic-go | 2660.910 | 3897.936 | 4.665 | 4.679 | 8.396 | 8.377 |
| quic-go → m-quic | 2738.530 | 4022.213 | 8.252 | 7.973 | 4.568 | 4.577 |

### Official runner smoke

Handshake and transfer passed for all four GCP pairs. Goodput is the mean ± sample standard deviation of five runs, in kbps.

| Client | m-quic server, GCP VM | m-quic server, development box | quic-go server, GCP VM | quic-go server, development box |
| --- | ---: | ---: | ---: | ---: |
| m-quic | 9469 (± 1) | 9468 (± 0) | 9480 (± 0) | 9478 (± 8) |
| quic-go | 9081 (± 33) | 9008 (± 78) | 9546 (± 14) | 9547 (± 18) |

Callgrind counts executed instructions deterministically, and the two hosts agree within a few percent despite run-to-run variation in socket scheduling. Native wall goodput was lower on the four-vCPU GCP VM even without competing workloads, while link-limited runner goodput agreed within 1% for all four pairs.

### Raw output

<details>
<summary>GCP VM baseline verification and quicbench</summary>

```text
== go vet
go: downloading golang.org/x/sys v0.50.0
go: downloading github.com/quic-go/quic-go v0.65.0
go: downloading github.com/marcopolo/simnet v0.0.7
go: downloading golang.org/x/crypto v0.59.0
go: downloading golang.org/x/time v0.12.0
go: downloading golang.org/x/net v0.62.0
vet rc=0
== go test
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench10	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/cmd/quicclient	0.018s
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicserver	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/hq	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/callgrind	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/perfcount	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/internal/sim	0.779s
ok  	origin.cursor.com/marcopolo/m-quic/internal/simtest	6.251s
?   	origin.cursor.com/marcopolo/m-quic/internal/testutil	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/tlsinterop	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/interop/peer	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/quic	1.040s
ok  	origin.cursor.com/marcopolo/m-quic/udp	0.324s
test rc=0
== quicbench callgrind
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3197684	3192392	-
memory	handshake	server	2697045	2691020	-
memory	download	client	4405796	4404632	4.202
memory	download	server	4301045	4300211	4.102
memory	download	total	8756758	8704843	8.351
loopback	handshake	client	3397747	3341893	-
loopback	handshake	server	3017408	2934345	-
loopback	download	client	5312096	5200004	5.066
loopback	download	server	5168422	5034594	4.929
loopback	download	total	10414603	10274155	9.932
loopback-jumbo	handshake	client	3421389	3336374	-
loopback-jumbo	handshake	server	2998197	2941893	-
loopback-jumbo	download	client	3877915	3698253	3.698
loopback-jumbo	download	server	3946105	3698522	3.763
loopback-jumbo	download	total	7807843	7396775	7.446
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1452	49	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
bench rc=0
BASELINE1_DONE
```

</details>

<details>
<summary>Development box quicbench</summary>

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3194395	3191490	-
memory	handshake	server	2696541	2692197	-
memory	download	client	4406463	4404632	4.202
memory	download	server	4305659	4300211	4.106
memory	download	total	8792743	8705133	8.385
loopback	handshake	client	3392204	3324261	-
loopback	handshake	server	3017030	2946985	-
loopback	download	client	5288023	5195101	5.043
loopback	download	server	5140633	4988061	4.902
loopback	download	total	10426768	10230578	9.944
loopback-jumbo	handshake	client	3402180	3317564	-
loopback-jumbo	handshake	server	3000708	2929389	-
loopback-jumbo	download	client	3729211	3621900	3.556
loopback-jumbo	download	server	3957372	3543934	3.774
loopback-jumbo	download	total	7688208	7196332	7.332
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1452	49	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

</details>

<details>
<summary>GCP VM bench/transfer10m.sh</summary>

```text
date: 2026-11-19T01:17:12+00:00
commit: 359c518425fd3ded8fd02af97fbf7a85c1403a89
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 7.0.0-1017-gcp
nproc: 4
Valgrind: valgrind-3.22.0
Model name:                              Intel(R) Xeon(R) CPU @ 2.80GHz
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): permission denied
net.core.rmem_default=212992
net.core.rmem_max=4194304
net.core.wmem_default=212992
net.core.wmem_max=4194304
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 01:17:12 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
m-quic->m-quic native end: 01:17:13 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 01:17:13 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
quic-go->quic-go native end: 01:17:13 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 01:17:14 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
m-quic->quic-go native end: 01:17:16 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 01:17:16 up 34 min,  1 user,  load average: 2.26, 1.70, 0.74
quic-go->m-quic native end: 01:17:18 up 34 min,  1 user,  load average: 2.08, 1.67, 0.74
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 01:17:18 up 34 min,  1 user,  load average: 2.08, 1.67, 0.74
m-quic->m-quic Callgrind client end: 01:17:20 up 34 min,  1 user,  load average: 2.08, 1.67, 0.74
m-quic->m-quic Callgrind server start: 01:17:20 up 34 min,  1 user,  load average: 2.08, 1.67, 0.74
m-quic->m-quic Callgrind server end: 01:17:22 up 34 min,  1 user,  load average: 1.99, 1.66, 0.74
quic-go->quic-go Callgrind client start: 01:17:22 up 34 min,  1 user,  load average: 1.99, 1.66, 0.74
quic-go->quic-go Callgrind client end: 01:17:24 up 34 min,  1 user,  load average: 1.99, 1.66, 0.74
quic-go->quic-go Callgrind server start: 01:17:24 up 34 min,  1 user,  load average: 1.99, 1.66, 0.74
quic-go->quic-go Callgrind server end: 01:17:27 up 35 min,  1 user,  load average: 1.91, 1.65, 0.74
m-quic->quic-go Callgrind client start: 01:17:27 up 35 min,  1 user,  load average: 1.91, 1.65, 0.74
m-quic->quic-go Callgrind client end: 01:17:29 up 35 min,  1 user,  load average: 1.91, 1.65, 0.74
m-quic->quic-go Callgrind server start: 01:17:29 up 35 min,  1 user,  load average: 1.91, 1.65, 0.74
m-quic->quic-go Callgrind server end: 01:17:31 up 35 min,  1 user,  load average: 1.76, 1.62, 0.74
quic-go->m-quic Callgrind client start: 01:17:31 up 35 min,  1 user,  load average: 1.76, 1.62, 0.74
quic-go->m-quic Callgrind client end: 01:17:34 up 35 min,  1 user,  load average: 1.76, 1.62, 0.74
quic-go->m-quic Callgrind server start: 01:17:34 up 35 min,  1 user,  load average: 1.76, 1.62, 0.74
quic-go->m-quic Callgrind server end: 01:17:36 up 35 min,  1 user,  load average: 1.62, 1.59, 0.73

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	22.498	19.162	24.602	19.882	16.771	21.577	444.482	406.471	521.853	3728.583	3409.729	4377.623
quic-go->quic-go	34.295	31.673	42.201	31.843	29.016	39.403	291.584	236.963	315.727	2445.985	1987.790	2648.510
m-quic->quic-go	31.525	30.114	33.967	28.632	27.294	31.273	317.205	294.404	332.070	2660.910	2469.641	2785.606
quic-go->m-quic	30.632	27.315	35.281	27.871	24.547	32.969	326.458	283.436	366.099	2738.530	2377.637	3071.062

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    22.498          19.162       24.602       19.882              16.771           21.577           444.482       406.471    521.853    3728.583       3409.729    4377.623
quic-go->quic-go  34.295          31.673       42.201       31.843              29.016           39.403           291.584       236.963    315.727    2445.985       1987.790    2648.510
m-quic->quic-go   31.525          30.114       33.967       28.632              27.294           31.273           317.205       294.404    332.070    2660.910       2469.641    2785.606
quic-go->m-quic   30.632          27.315       35.281       27.871              24.547           32.969           326.458       283.436    366.099    2738.530       2377.637    3071.062

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	24.870	2318.0	5445624.0
m-quic->m-quic	server	27.308	1941.0	5464024.0
quic-go->quic-go	client	52.323	27359.0	2119072.0
quic-go->quic-go	server	55.249	13838.0	2184816.0
m-quic->quic-go	client	28.368	2695.0	5462920.0
m-quic->quic-go	server	53.092	13136.0	1554328.0
quic-go->m-quic	client	51.275	26857.0	2450584.0
quic-go->m-quic	server	32.414	2005.0	5472112.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  24.870  2318.0   5445624.0
m-quic->m-quic    server  27.308  1941.0   5464024.0
quic-go->quic-go  client  52.323  27359.0  2119072.0
quic-go->quic-go  server  55.249  13838.0  2184816.0
m-quic->quic-go   client  28.368  2695.0   5462920.0
m-quic->quic-go   server  53.092  13136.0  1554328.0
quic-go->m-quic   client  51.275  26857.0  2450584.0
quic-go->m-quic   server  32.414  2005.0   5472112.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	272
quic-go->quic-go	server	1441	1441	8146
m-quic->quic-go	client	36	1452	-
m-quic->quic-go	server	1441	1441	8238
quic-go->m-quic	client	38	1441	277
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           272
quic-go->quic-go  server  1441            1441           8146
m-quic->quic-go   client  36              1452           -
m-quic->quic-go   server  1441            1441           8238
quic-go->m-quic   client  38              1441           277
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	72957909	6.958	47469852	4.527
m-quic->m-quic	server	72333831	6.898	46966395	4.479
quic-go->quic-go	client	113146060	10.790	87627493	8.357
quic-go->quic-go	server	112630873	10.741	87917739	8.384
m-quic->quic-go	client	74370080	7.092	48916380	4.665
m-quic->quic-go	server	112762582	10.754	88039766	8.396
quic-go->m-quic	client	112121672	10.693	86533448	8.252
quic-go->m-quic	server	73331605	6.993	47901705	4.568

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  72957909   6.958       47469852   4.527
m-quic->m-quic    server  72333831   6.898       46966395   4.479
quic-go->quic-go  client  113146060  10.790      87627493   8.357
quic-go->quic-go  server  112630873  10.741      87917739   8.384
m-quic->quic-go   client  74370080   7.092       48916380   4.665
m-quic->quic-go   server  112762582  10.754      88039766   8.396
quic-go->m-quic   client  112121672  10.693      86533448   8.252
quic-go->m-quic   server  73331605   6.993       47901705   4.568
```

</details>

<details>
<summary>Development box bench/transfer10m.sh</summary>

```text
date: 2026-11-18T17:17:18-08:00
commit: 359c518425fd3ded8fd02af97fbf7a85c1403a89
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 17:17:18 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
m-quic->m-quic native end: 17:17:18 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 17:17:18 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
quic-go->quic-go native end: 17:17:19 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 17:17:19 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
m-quic->quic-go native end: 17:17:21 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 17:17:21 up 10:10,  0 users,  load average: 4.58, 5.13, 4.82
quic-go->m-quic native end: 17:17:23 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 17:17:23 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
m-quic->m-quic Callgrind client end: 17:17:25 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
m-quic->m-quic Callgrind server start: 17:17:25 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
m-quic->m-quic Callgrind server end: 17:17:26 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
quic-go->quic-go Callgrind client start: 17:17:26 up 10:10,  0 users,  load average: 4.53, 5.11, 4.81
quic-go->quic-go Callgrind client end: 17:17:28 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
quic-go->quic-go Callgrind server start: 17:17:28 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
quic-go->quic-go Callgrind server end: 17:17:30 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
m-quic->quic-go Callgrind client start: 17:17:30 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
m-quic->quic-go Callgrind client end: 17:17:32 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
m-quic->quic-go Callgrind server start: 17:17:32 up 10:11,  0 users,  load average: 4.41, 5.07, 4.80
m-quic->quic-go Callgrind server end: 17:17:34 up 10:11,  0 users,  load average: 4.37, 5.06, 4.80
quic-go->m-quic Callgrind client start: 17:17:34 up 10:11,  0 users,  load average: 4.37, 5.06, 4.80
quic-go->m-quic Callgrind client end: 17:17:36 up 10:11,  0 users,  load average: 4.37, 5.06, 4.80
quic-go->m-quic Callgrind server start: 17:17:36 up 10:11,  0 users,  load average: 4.37, 5.06, 4.80
quic-go->m-quic Callgrind server end: 17:17:37 up 10:11,  0 users,  load average: 4.43, 5.06, 4.80

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	16.508	12.997	20.959	14.738	11.226	19.432	605.765	477.119	769.436	5081.523	4002.367	6454.498
quic-go->quic-go	24.586	19.255	28.557	22.688	17.633	27.032	406.737	350.173	519.339	3411.954	2937.468	4356.527
m-quic->quic-go	21.521	19.110	33.778	19.098	17.102	30.436	464.670	296.054	523.293	3897.936	2483.481	4389.702
quic-go->m-quic	20.856	17.732	27.870	18.819	16.001	25.869	479.485	358.813	563.949	4022.213	3009.939	4730.751

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    16.508          12.997       20.959       14.738              11.226           19.432           605.765       477.119    769.436    5081.523       4002.367    6454.498
quic-go->quic-go  24.586          19.255       28.557       22.688              17.633           27.032           406.737       350.173    519.339    3411.954       2937.468    4356.527
m-quic->quic-go   21.521          19.110       33.778       19.098              17.102           30.436           464.670       296.054    523.293    3897.936       2483.481    4389.702
quic-go->m-quic   20.856          17.732       27.870       18.819              16.001           25.869           479.485       358.813    563.949    4022.213       3009.939    4730.751

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	14.330	2244.0	5449808.0
m-quic->m-quic	server	17.963	2049.0	5476096.0
quic-go->quic-go	client	31.460	27276.0	2076608.0
quic-go->quic-go	server	30.231	13468.0	1844784.0
m-quic->quic-go	client	17.045	2592.0	5468400.0
m-quic->quic-go	server	34.191	13353.0	1651040.0
quic-go->m-quic	client	37.744	26780.0	2592696.0
quic-go->m-quic	server	23.226	2119.0	5486264.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  14.330  2244.0   5449808.0
m-quic->m-quic    server  17.963  2049.0   5476096.0
quic-go->quic-go  client  31.460  27276.0  2076608.0
quic-go->quic-go  server  30.231  13468.0  1844784.0
m-quic->quic-go   client  17.045  2592.0   5468400.0
m-quic->quic-go   server  34.191  13353.0  1651040.0
quic-go->m-quic   client  37.744  26780.0  2592696.0
quic-go->m-quic   server  23.226  2119.0   5486264.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	287
quic-go->quic-go	server	1441	1441	8038
m-quic->quic-go	client	36	1452	-
m-quic->quic-go	server	1435	1435	7890
quic-go->m-quic	client	38	1441	240
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           287
quic-go->quic-go  server  1441            1441           8038
m-quic->quic-go   client  36              1452           -
m-quic->quic-go   server  1435            1435           7890
quic-go->m-quic   client  38              1441           240
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	73065586	6.968	47503834	4.530
m-quic->m-quic	server	72607684	6.924	47009685	4.483
quic-go->quic-go	client	113368645	10.812	87712086	8.365
quic-go->quic-go	server	111657745	10.649	86909536	8.288
m-quic->quic-go	client	74620809	7.116	49058578	4.679
m-quic->quic-go	server	112745549	10.752	87835101	8.377
quic-go->m-quic	client	109342032	10.428	83604490	7.973
quic-go->m-quic	server	73576642	7.017	47994415	4.577

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  73065586   6.968       47503834   4.530
m-quic->m-quic    server  72607684   6.924       47009685   4.483
quic-go->quic-go  client  113368645  10.812      87712086   8.365
quic-go->quic-go  server  111657745  10.649      86909536   8.288
m-quic->quic-go   client  74620809   7.116       49058578   4.679
m-quic->quic-go   server  112745549  10.752      87835101   8.377
quic-go->m-quic   client  109342032  10.428      83604490   7.973
quic-go->m-quic   server  73576642   7.017       47994415   4.577
```

</details>

<details>
<summary>GCP VM official runner smoke</summary>

```text
Saving logs to smoke-359c518.
Run took 0:20:29.426569
Server: m-quic. Client: m-quic. Running test case: handshake
Server: m-quic. Client: m-quic. Running test case: transfer
Server: m-quic. Client: m-quic. Running test case: goodput
Server: m-quic. Client: m-quic. Running test case: goodput
Server: m-quic. Client: m-quic. Running test case: goodput
Server: m-quic. Client: m-quic. Running test case: goodput
Server: m-quic. Client: m-quic. Running test case: goodput
Server: quic-go. Client: m-quic. Running test case: handshake
Server: quic-go. Client: m-quic. Running test case: transfer
Server: quic-go. Client: m-quic. Running test case: goodput
Server: quic-go. Client: m-quic. Running test case: goodput
Server: quic-go. Client: m-quic. Running test case: goodput
Server: quic-go. Client: m-quic. Running test case: goodput
Server: quic-go. Client: m-quic. Running test case: goodput
Server: m-quic. Client: quic-go. Running test case: handshake
Server: m-quic. Client: quic-go. Running test case: transfer
Server: m-quic. Client: quic-go. Running test case: goodput
Server: m-quic. Client: quic-go. Running test case: goodput
Server: m-quic. Client: quic-go. Running test case: goodput
Server: m-quic. Client: quic-go. Running test case: goodput
Server: m-quic. Client: quic-go. Running test case: goodput
Server: quic-go. Client: quic-go. Running test case: handshake
Server: quic-go. Client: quic-go. Running test case: transfer
Server: quic-go. Client: quic-go. Running test case: goodput
Server: quic-go. Client: quic-go. Running test case: goodput
Server: quic-go. Client: quic-go. Running test case: goodput
Server: quic-go. Client: quic-go. Running test case: goodput
Server: quic-go. Client: quic-go. Running test case: goodput
|         |         m-quic        |        quic-go        |
| :-----: | :-------------------: | :-------------------: |
|  m-quic | ✓(H,DC)<br>?()<br>✕() | ✓(H,DC)<br>?()<br>✕() |
| quic-go | ✓(H,DC)<br>?()<br>✕() | ✓(H,DC)<br>?()<br>✕() |
|         |        m-quic       |       quic-go       |
| :-----: | :-----------------: | :-----------------: |
|  m-quic |  G: 9469 (± 1) kbps |  G: 9480 (± 0) kbps |
| quic-go | G: 9081 (± 33) kbps | G: 9546 (± 14) kbps |
```

</details>

## Historical batch pacing and socket fast path

Measured on November 18, 2026 using Go 1.27.3 and Valgrind 3.24.0. The baseline is `2a542eb5d2873d2f9619c10d58987acb94d19df6` and the regression is `fc573659996f967df4187649b0399862095bcd4c`, which has the same code as the starting HEAD `9f0507efcf5eda962336313ec4b88ee1b5f19015`. The after column is `cd57bd47bba951a618630c23ff7af1d9a2fbd71c`. The 1 MiB and 10 MiB socket numbers are fresh runs. The first two shaped-link values are the prior runs recorded below.

| Metric | Before `2a542eb` | Regressed `fc57365` | After `cd57bd4` |
| --- | ---: | ---: | ---: |
| 1 MiB loopback, median Ir/byte | 10.364 | 14.653 | 9.988 |
| 1 MiB memory, median Ir/byte | 8.445 | 8.855 | 8.435 |
| 1 MiB loopback-jumbo, median Ir/byte | 7.344 | 9.646 | 7.341 |
| 10 MiB native wall goodput (Mbit/s) | 6396.868 | 2284.026 | 6149.911 |
| 10 MiB client transfer-window Ir | 46506730 | 49127054 | 47500179 |
| 10 MiB server transfer-window Ir | 59899396 | 100667796 | 47251942 |
| 10 MiB shaped-link goodput (Mbit/s), default windows | 9.494165608 | 9.489102924 | 9.491644112 |

The separate native runs put the after median at 6,149.911 Mbit/s, above the previously recorded 5,188.634 Mbit/s baseline and 3.9% below the fresh 6,396.868 Mbit/s baseline. A matched follow-up alternated baseline and after first in each pair, with two warmups and 15 measured pairs on the same tmpfs fixture. The median increased from 5,738.593 to 6,341.343 Mbit/s in that run. The unpaired native runs show the sensitivity of wall throughput to run conditions. The server's Callgrind transfer window improved from 59,899,396 to 47,251,942 Ir against the fresh baseline.

### Loopback attribution

The tables use the download-phase profiles from 15 unmodified `quicbench` runs per revision at the default UDP payload cap. Function costs are exclusive Ir. Each column is the per-function median across processes of that role, and the delta subtracts those medians. The harness's total is the median of each paired client-plus-server sample.

| Client function | Before Ir | Regressed Ir | Delta Ir | After Ir |
| --- | ---: | ---: | ---: | ---: |
| `udp.(*linuxSocket).receive` | 110,297 | 280,446 | +170,149 | 100,008 |
| `quic.(*Conn).sendPacket` | 23,614 | 75,533 | +51,919 | 22,488 |
| `runtime.unlock2` | 50,770 | 87,322 | +36,552 | 62,874 |
| `quic.(*Conn).nextSegment` | 14,493 | 48,285 | +33,792 | 15,285 |
| `udp.run'2` | 420 | 30,587 | +30,167 | 3,179 |
| `runtime.netpoll` | 25,496 | 49,456 | +23,960 | 28,334 |
| `quic.(*Conn).receivePacket` | 406,202 | 429,152 | +22,950 | 428,400 |
| `runtime.nanotime1.abi0` | 23,482 | 45,312 | +21,830 | 26,138 |
| `quic.(*Conn).Send` | 11,091 | 30,215 | +19,124 | 3,412 |
| `runtime.stealWork` | 19,700 | 37,824 | +18,124 | 24,428 |

Median Go poll park commits were 25 → 61 → 27.

| Server function | Before Ir | Regressed Ir | Delta Ir | After Ir |
| --- | ---: | ---: | ---: | ---: |
| `quic.(*Conn).deadline` | 60,296 | 740,127 | +679,831 | 3,770 |
| `udp.(*linuxSocket).receive` | 39,248 | 340,370 | +301,122 | 49,956 |
| `quic.(*Conn).acknowledge` | 250,318 | 464,721 | +214,403 | 202,609 |
| `quic.(*Conn).detectLoss` | 138,355 | 295,935 | +157,580 | 685 |
| `quic.(*Endpoint).Send` | 91,076 | 209,355 | +118,279 | 95,579 |
| `errors.is` | 1,872 | 102,685 | +100,813 | 0 |
| `udp.serve` | 56,876 | 153,913 | +97,037 | 41,478 |
| `runtime.unlock2` | 21,492 | 110,596 | +89,104 | 31,890 |
| `runtime.getitab` | 1,856 | 83,352 | +81,496 | 416 |
| `quic.(*Conn).sendPacket` | 355,606 | 428,698 | +73,092 | 338,226 |

Median Go poll park commits were 9 → 52 → 14.

In the regressed server profile, `pacer.sent` ran 750 times and used 24,144 exclusive Ir. The recovery deadline scan alone added 679,831 median Ir. The client AES-GCM decryption body used 2,512,100 → 2,511,897 median Ir, and the server encryption body used 2,577,908 → 2,577,706. Receive-window growth ran only on consumption-driven limit updates. Its timestamp bookkeeping stops at the configured maximum.

The 250 µs pacer and ten-datagram GSO cap split the same server packet count into many more sends. The server usually returned to the loop for a pacing deadline, while the client saw smaller receives and generated more ACKs despite the two-packet ACK threshold. Delayed ACK deadlines were a secondary source of client wakeups. The revised byte budget uses integer rate arithmetic once per batch and caps saved credit at a full GSO batch. Recovery deadlines now use the oldest outstanding packet in each space, and only the application space contributes a delayed ACK deadline. Linux gathers full GSO batches from the packet buffers in one syscall.

### Per-transfer loop and socket counts

These are medians of three separate, counter-instrumented Callgrind loopback downloads per revision. Counters reset at each worker's normal established marker. Packets count QUIC packets emitted and ACK packets include piggybacked ACK frames. Batch widths use successful syscall returns and report the median of each transfer's mean width. UDP syscall counts include retries. Readiness counts are raw reads returning data after an EAGAIN. Timer wakes are read-deadline returns, including deadlines already expired before a UDP syscall. Go poll park commits above come from the unmodified profiles.

| Metric | Client before | Client regressed | Client after | Server before | Server regressed | Server after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Packets sent | 34 | 76 | 34 | 751 | 751 | 751 |
| Packets carrying ACK | 31 | 73 | 31 | 3 | 3 | 3 |
| Conn.Send calls | 53 | 114 | 53 | 38 | 152 | 40 |
| Connection receive calls | 31 | 91 | 32 | 16 | 33 | 17 |
| Conn.HandleTimeout calls | 53 | 114 | 53 | 18 | 153 | 21 |
| Conn.NextTimeout calls | 51 | 112 | 51 | 18 | 153 | 21 |
| GSO sendmsg syscalls | 0 | 0 | 0 | 44 | 90 | 26 |
| Datagrams per successful GSO batch | — | — | — | 15.705 | 7.733 | 26.577 |
| sendmmsg syscalls | 32 | 75 | 32 | 5 | 40 | 5 |
| Datagrams per successful sendmmsg batch | 1.062 | 1.013 | 1.062 | 12.000 | 1.250 | 12.000 |
| recvmmsg syscalls | 49 | 152 | 51 | 24 | 82 | 34 |
| UDP data syscalls, total | 84 | 227 | 83 | 73 | 217 | 64 |
| recvmmsg EAGAIN returns | 27 | 67 | 27 | 8 | 49 | 17 |
| Socket reads ready after EAGAIN | 8 | 45 | 8 | 6 | 18 | 12 |
| Socket read deadlines after EAGAIN | 20 | 20 | 19 | 2 | 31 | 4 |
| SetReadDeadline calls | 51 | 112 | 51 | 18 | 153 | 21 |
| Read-deadline returns | 20 | 21 | 19 | 2 | 118 | 4 |
| Pacing deadline selections | — | 4 | 0 | — | 142 | 5 |
| Delayed ACK deadline selections | — | 18 | 1 | — | 0 | 0 |

Deadline selections count a pacing or ACK timer replacing the current recovery deadline before the final path and PMTU comparison. A selected deadline can be superseded by incoming data. A dash indicates an absent feature or a syscall batch type with no successful calls.

<details>
<summary>Raw per-transfer diagnostic counters</summary>

```text
2a542eb
socket_cap=1452 side=server quic={Send:35 Receive:13 Timeout:14 NextTimeout:14 Packets:751 ACK:3} udp={GSO:[0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 43 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 2 0 0 0 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:44 SendmmsgCalls:5 RecvmmsgCalls:19 RecvmmsgEAGAIN:6 RecvmmsgReady:5 RecvmmsgWaitTimeout:1 ReceiveDeadline:14 TimerWakes:1}
socket_cap=1452 side=client quic={Send:53 Receive:31 Timeout:53 NextTimeout:51 Packets:34 ACK:31} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 30 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:32 RecvmmsgCalls:67 RecvmmsgEAGAIN:36 RecvmmsgReady:16 RecvmmsgWaitTimeout:20 ReceiveDeadline:51 TimerWakes:20}
socket_cap=1452 side=server quic={Send:38 Receive:16 Timeout:18 NextTimeout:18 Packets:752 ACK:3} udp={GSO:[0 0 0 1 2 0 0 0 1 0 2 1 0 0 0 0 41 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 4 0 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:48 SendmmsgCalls:6 RecvmmsgCalls:25 RecvmmsgEAGAIN:9 RecvmmsgReady:7 RecvmmsgWaitTimeout:2 ReceiveDeadline:18 TimerWakes:2}
socket_cap=1452 side=client quic={Send:55 Receive:35 Timeout:55 NextTimeout:53 Packets:37 ACK:34} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 33 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:35 RecvmmsgCalls:49 RecvmmsgEAGAIN:26 RecvmmsgReady:8 RecvmmsgWaitTimeout:18 ReceiveDeadline:53 TimerWakes:18}
socket_cap=1452 side=server quic={Send:39 Receive:16 Timeout:18 NextTimeout:18 Packets:751 ACK:3} udp={GSO:[0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 43 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 2 0 0 0 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:44 SendmmsgCalls:5 RecvmmsgCalls:24 RecvmmsgEAGAIN:8 RecvmmsgReady:6 RecvmmsgWaitTimeout:2 ReceiveDeadline:18 TimerWakes:2}
socket_cap=1452 side=client quic={Send:51 Receive:29 Timeout:51 NextTimeout:49 Packets:32 ACK:29} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 28 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:30 RecvmmsgCalls:45 RecvmmsgEAGAIN:27 RecvmmsgReady:7 RecvmmsgWaitTimeout:20 ReceiveDeadline:49 TimerWakes:20}

fc57365
socket_cap=1452 side=server quic={Send:153 Receive:36 Timeout:154 NextTimeout:154 Packets:751 ACK:3} udp={GSO:[0 0 8 2 4 18 0 1 12 0 47 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 38 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:92 SendmmsgCalls:40 RecvmmsgCalls:85 RecvmmsgEAGAIN:49 RecvmmsgReady:18 RecvmmsgWaitTimeout:31 ReceiveDeadline:154 TimerWakes:118} selected_pacing_and_ack_deadlines=[142 0]
socket_cap=1452 side=client quic={Send:101 Receive:80 Timeout:101 NextTimeout:99 Packets:65 ACK:62} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 63 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:64 RecvmmsgCalls:127 RecvmmsgEAGAIN:57 RecvmmsgReady:39 RecvmmsgWaitTimeout:18 ReceiveDeadline:99 TimerWakes:19} selected_pacing_and_ack_deadlines=[3 18]
socket_cap=1452 side=server quic={Send:145 Receive:33 Timeout:146 NextTimeout:146 Packets:751 ACK:3} udp={GSO:[0 0 7 6 1 15 1 0 8 0 52 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 38 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:90 SendmmsgCalls:40 RecvmmsgCalls:80 RecvmmsgEAGAIN:47 RecvmmsgReady:21 RecvmmsgWaitTimeout:26 ReceiveDeadline:146 TimerWakes:113} selected_pacing_and_ack_deadlines=[136 0]
socket_cap=1452 side=client quic={Send:114 Receive:91 Timeout:114 NextTimeout:112 Packets:76 ACK:73} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 74 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:75 RecvmmsgCalls:152 RecvmmsgEAGAIN:67 RecvmmsgReady:45 RecvmmsgWaitTimeout:20 ReceiveDeadline:112 TimerWakes:21} selected_pacing_and_ack_deadlines=[4 18]
socket_cap=1452 side=server quic={Send:152 Receive:33 Timeout:153 NextTimeout:153 Packets:751 ACK:3} udp={GSO:[0 0 7 2 3 17 1 9 0 0 51 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 43 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:90 SendmmsgCalls:45 RecvmmsgCalls:82 RecvmmsgEAGAIN:49 RecvmmsgReady:18 RecvmmsgWaitTimeout:31 ReceiveDeadline:153 TimerWakes:120} selected_pacing_and_ack_deadlines=[143 0]
socket_cap=1452 side=client quic={Send:126 Receive:103 Timeout:126 NextTimeout:124 Packets:86 ACK:83} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 84 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:85 RecvmmsgCalls:176 RecvmmsgEAGAIN:74 RecvmmsgReady:53 RecvmmsgWaitTimeout:20 ReceiveDeadline:124 TimerWakes:21} selected_pacing_and_ack_deadlines=[4 20]

verified
socket_cap=1452 side=server quic={Send:40 Receive:17 Timeout:21 NextTimeout:21 Packets:751 ACK:3} udp={GSO:[0 0 0 1 0 0 1 0 1 0 0 0 2 0 0 1 0 0 0 0 0 0 0 0 0 0 0 1 0 0 0 0 19] Sendmmsg:[0 2 0 0 0 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:26 SendmmsgCalls:5 RecvmmsgCalls:32 RecvmmsgEAGAIN:15 RecvmmsgReady:11 RecvmmsgWaitTimeout:4 ReceiveDeadline:21 TimerWakes:4} selected_pacing_and_ack_deadlines=[5 2]
socket_cap=1452 side=client quic={Send:53 Receive:32 Timeout:53 NextTimeout:51 Packets:34 ACK:31} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 30 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:32 RecvmmsgCalls:56 RecvmmsgEAGAIN:27 RecvmmsgReady:7 RecvmmsgWaitTimeout:19 ReceiveDeadline:51 TimerWakes:19} selected_pacing_and_ack_deadlines=[0 1]
socket_cap=1452 side=server quic={Send:40 Receive:17 Timeout:21 NextTimeout:21 Packets:751 ACK:3} udp={GSO:[0 0 0 0 0 0 0 0 0 0 1 2 0 0 0 1 1 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 19] Sendmmsg:[0 2 0 0 0 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:25 SendmmsgCalls:5 RecvmmsgCalls:34 RecvmmsgEAGAIN:17 RecvmmsgReady:12 RecvmmsgWaitTimeout:4 ReceiveDeadline:21 TimerWakes:4} selected_pacing_and_ack_deadlines=[5 0]
socket_cap=1452 side=client quic={Send:49 Receive:29 Timeout:49 NextTimeout:47 Packets:32 ACK:29} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 28 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:30 RecvmmsgCalls:45 RecvmmsgEAGAIN:27 RecvmmsgReady:9 RecvmmsgWaitTimeout:18 ReceiveDeadline:47 TimerWakes:18} selected_pacing_and_ack_deadlines=[0 0]
socket_cap=1452 side=server quic={Send:45 Receive:21 Timeout:26 NextTimeout:26 Packets:763 ACK:3} udp={GSO:[0 0 1 0 1 0 0 0 0 1 0 2 0 0 1 0 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 19] Sendmmsg:[0 2 0 0 0 0 0 0 0 0 2 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1] SendmsgCalls:27 SendmmsgCalls:6 RecvmmsgCalls:39 RecvmmsgEAGAIN:18 RecvmmsgReady:12 RecvmmsgWaitTimeout:5 ReceiveDeadline:26 TimerWakes:5} selected_pacing_and_ack_deadlines=[5 0]
socket_cap=1452 side=client quic={Send:59 Receive:34 Timeout:59 NextTimeout:57 Packets:34 ACK:31} udp={GSO:[0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] Sendmmsg:[0 30 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0] SendmsgCalls:0 SendmmsgCalls:32 RecvmmsgCalls:51 RecvmmsgEAGAIN:31 RecvmmsgReady:8 RecvmmsgWaitTimeout:23 ReceiveDeadline:57 TimerWakes:23} selected_pacing_and_ack_deadlines=[0 3]
```

</details>

### Exact benchmark and verification output

Each 1 MiB run used `CGO_ENABLED=0 go build -o "$dir/quicbench" ./cmd/quicbench` and `quicbench -counter=auto -n 15 -profiles "$dir/profiles"`. Each 10 MiB run used the complete `bench/transfer10m.sh` with 15 replicas and Callgrind. The output below preserves the measured values and timings. The interleaved run uses the same native benchmark workers. Its sample columns are pair number, build, wall ns, client CPU ns, and server CPU ns. Its summary columns are median, minimum, and maximum wall Mbit/s.

<details>
<summary>2a542eb quicbench</summary>

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3200961	3197120	-
memory	handshake	server	2697387	2693141	-
memory	download	client	4428382	4427570	4.223
memory	download	server	4411269	4353151	4.207
memory	download	total	8855338	8782345	8.445
loopback	handshake	client	3406775	3336911	-
loopback	handshake	server	2999296	2919865	-
loopback	download	client	5356853	5232174	5.109
loopback	download	server	5529447	5331051	5.273
loopback	download	total	10867410	10672200	10.364
loopback-jumbo	handshake	client	3401648	3334621	-
loopback-jumbo	handshake	server	2956012	2885742	-
loopback-jumbo	download	client	3775372	3679757	3.600
loopback-jumbo	download	server	3950557	3645678	3.768
loopback-jumbo	download	total	7700703	7375736	7.344
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

</details>

<details>
<summary>2a542eb bench/transfer10m.sh</summary>

```text
date: 2026-11-18T10:52:04-08:00
commit: 2a542eb5d2873d2f9619c10d58987acb94d19df6
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 10:52:04 up  4:23,  0 users,  load average: 4.71, 3.73, 3.41
m-quic->m-quic native end: 10:52:05 up  4:23,  0 users,  load average: 4.71, 3.73, 3.41
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 10:52:05 up  4:23,  0 users,  load average: 4.71, 3.73, 3.41
quic-go->quic-go native end: 10:52:05 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 10:52:05 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
m-quic->quic-go native end: 10:52:07 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 10:52:07 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
quic-go->m-quic native end: 10:52:09 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 10:52:09 up  4:23,  0 users,  load average: 4.81, 3.77, 3.42
m-quic->m-quic Callgrind client end: 10:52:11 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
m-quic->m-quic Callgrind server start: 10:52:11 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
m-quic->m-quic Callgrind server end: 10:52:12 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
quic-go->quic-go Callgrind client start: 10:52:12 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
quic-go->quic-go Callgrind client end: 10:52:14 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
quic-go->quic-go Callgrind server start: 10:52:14 up  4:23,  0 users,  load average: 4.83, 3.79, 3.43
quic-go->quic-go Callgrind server end: 10:52:16 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
m-quic->quic-go Callgrind client start: 10:52:16 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
m-quic->quic-go Callgrind client end: 10:52:17 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
m-quic->quic-go Callgrind server start: 10:52:17 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
m-quic->quic-go Callgrind server end: 10:52:19 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
quic-go->m-quic Callgrind client start: 10:52:19 up  4:23,  0 users,  load average: 5.08, 3.86, 3.45
quic-go->m-quic Callgrind client end: 10:52:21 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48
quic-go->m-quic Callgrind server start: 10:52:21 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48
quic-go->m-quic Callgrind server end: 10:52:22 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	13.114	11.894	18.314	11.702	10.528	16.467	762.566	546.033	840.729	6396.868	4580.454	7052.544
quic-go->quic-go	21.999	18.597	26.954	20.548	17.197	25.631	454.575	370.998	537.731	3813.248	3112.156	4510.815
m-quic->quic-go	20.773	17.601	34.322	18.631	15.955	32.598	481.404	291.357	568.140	4038.311	2444.078	4765.907
quic-go->m-quic	21.416	17.911	27.678	19.508	16.367	25.738	466.937	361.300	558.321	3916.948	3030.807	4683.532

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    13.114          11.894       18.314       11.702              10.528           16.467           762.566       546.033    840.729    6396.868       4580.454    7052.544
quic-go->quic-go  21.999          18.597       26.954       20.548              17.197           25.631           454.575       370.998    537.731    3813.248       3112.156    4510.815
m-quic->quic-go   20.773          17.601       34.322       18.631              15.955           32.598           481.404       291.357    568.140    4038.311       2444.078    4765.907
quic-go->m-quic   21.416          17.911       27.678       19.508              16.367           25.738           466.937       361.300    558.321    3916.948       3030.807    4683.532

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	12.904	2508.0	5528528.0
m-quic->m-quic	server	15.798	2376.0	5565680.0
quic-go->quic-go	client	29.005	28803.0	2882384.0
quic-go->quic-go	server	28.018	14272.0	2149720.0
m-quic->quic-go	client	13.880	2849.0	5546552.0
m-quic->quic-go	server	25.844	13346.0	1651088.0
quic-go->m-quic	client	31.146	27725.0	3098640.0
quic-go->m-quic	server	21.656	2644.0	5575896.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  12.904  2508.0   5528528.0
m-quic->m-quic    server  15.798  2376.0   5565680.0
quic-go->quic-go  client  29.005  28803.0  2882384.0
quic-go->quic-go  server  28.018  14272.0  2149720.0
m-quic->quic-go   client  13.880  2849.0   5546552.0
m-quic->quic-go   server  25.844  13346.0  1651088.0
quic-go->m-quic   client  31.146  27725.0  3098640.0
quic-go->m-quic   server  21.656  2644.0   5575896.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	277
quic-go->quic-go	server	1441	1441	8244
m-quic->quic-go	client	32	1452	-
m-quic->quic-go	server	1441	1441	7935
quic-go->m-quic	client	38	1441	278
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           277
quic-go->quic-go  server  1441            1441           8244
m-quic->quic-go   client  32              1452           -
m-quic->quic-go   server  1441            1441           7935
quic-go->m-quic   client  38              1441           278
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	73484611	7.008	46506730	4.435
m-quic->m-quic	server	85515321	8.155	59899396	5.712
quic-go->quic-go	client	113970189	10.869	88252486	8.416
quic-go->quic-go	server	113253932	10.801	88359749	8.427
m-quic->quic-go	client	75140112	7.166	48147860	4.592
m-quic->quic-go	server	112743305	10.752	87786565	8.372
quic-go->m-quic	client	109704098	10.462	83843358	7.996
quic-go->m-quic	server	93716769	8.938	68055328	6.490

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  73484611   7.008       46506730   4.435
m-quic->m-quic    server  85515321   8.155       59899396   5.712
quic-go->quic-go  client  113970189  10.869      88252486   8.416
quic-go->quic-go  server  113253932  10.801      88359749   8.427
m-quic->quic-go   client  75140112   7.166       48147860   4.592
m-quic->quic-go   server  112743305  10.752      87786565   8.372
quic-go->m-quic   client  109704098  10.462      83843358   7.996
quic-go->m-quic   server  93716769   8.938       68055328   6.490
```

</details>

<details>
<summary>fc57365 quicbench</summary>

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3196643	3191734	-
memory	handshake	server	2691742	2684472	-
memory	download	client	4665036	4614695	4.449
memory	download	server	4594739	4594517	4.382
memory	download	total	9284741	9209212	8.855
loopback	handshake	client	3400804	3342232	-
loopback	handshake	server	3006052	2857046	-
loopback	download	client	6326578	6024675	6.033
loopback	download	server	9054610	8595850	8.635
loopback	download	total	15364898	14820844	14.653
loopback-jumbo	handshake	client	3386716	3334779	-
loopback-jumbo	handshake	server	2996995	2941728	-
loopback-jumbo	download	client	4561070	4444490	4.350
loopback-jumbo	download	server	5529866	5392429	5.274
loopback-jumbo	download	total	10115055	9888576	9.646
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

</details>

<details>
<summary>fc57365 bench/transfer10m.sh</summary>

```text
date: 2026-11-18T10:52:23-08:00
commit: fc573659996f967df4187649b0399862095bcd4c
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 10:52:23 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48
m-quic->m-quic native end: 10:52:24 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 10:52:24 up  4:23,  0 users,  load average: 5.40, 3.94, 3.48
quic-go->quic-go native end: 10:52:25 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 10:52:25 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
m-quic->quic-go native end: 10:52:27 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 10:52:27 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
quic-go->m-quic native end: 10:52:29 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 10:52:29 up  4:23,  0 users,  load average: 5.85, 4.06, 3.52
m-quic->m-quic Callgrind client end: 10:52:31 up  4:23,  0 users,  load average: 6.26, 4.18, 3.57
m-quic->m-quic Callgrind server start: 10:52:31 up  4:23,  0 users,  load average: 6.26, 4.18, 3.57
m-quic->m-quic Callgrind server end: 10:52:32 up  4:24,  0 users,  load average: 6.26, 4.18, 3.57
quic-go->quic-go Callgrind client start: 10:52:32 up  4:24,  0 users,  load average: 6.26, 4.18, 3.57
quic-go->quic-go Callgrind client end: 10:52:34 up  4:24,  0 users,  load average: 6.26, 4.18, 3.57
quic-go->quic-go Callgrind server start: 10:52:34 up  4:24,  0 users,  load average: 6.26, 4.18, 3.57
quic-go->quic-go Callgrind server end: 10:52:36 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
m-quic->quic-go Callgrind client start: 10:52:36 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
m-quic->quic-go Callgrind client end: 10:52:37 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
m-quic->quic-go Callgrind server start: 10:52:37 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
m-quic->quic-go Callgrind server end: 10:52:39 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
quic-go->m-quic Callgrind client start: 10:52:39 up  4:24,  0 users,  load average: 6.24, 4.21, 3.58
quic-go->m-quic Callgrind client end: 10:52:41 up  4:24,  0 users,  load average: 6.22, 4.24, 3.59
quic-go->m-quic Callgrind server start: 10:52:41 up  4:24,  0 users,  load average: 6.22, 4.24, 3.59
quic-go->m-quic Callgrind server end: 10:52:43 up  4:24,  0 users,  load average: 6.22, 4.24, 3.59

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	36.727	22.243	50.747	34.539	20.926	49.399	272.277	197.056	449.575	2284.026	1653.027	3771.310
quic-go->quic-go	32.747	23.876	64.167	30.415	22.626	62.656	305.369	155.843	418.836	2561.618	1307.302	3513.451
m-quic->quic-go	21.044	16.402	32.666	18.265	14.789	29.445	475.203	306.128	609.672	3986.291	2567.991	5114.301
quic-go->m-quic	31.108	22.617	138.680	29.646	21.197	136.942	321.465	72.109	442.144	2696.644	604.891	3708.974

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    36.727          22.243       50.747       34.539              20.926           49.399           272.277       197.056    449.575    2284.026       1653.027    3771.310
quic-go->quic-go  32.747          23.876       64.167       30.415              22.626           62.656           305.369       155.843    418.836    2561.618       1307.302    3513.451
m-quic->quic-go   21.044          16.402       32.666       18.265              14.789           29.445           475.203       306.128    609.672    3986.291       2567.991    5114.301
quic-go->m-quic   31.108          22.617       138.680      29.646              21.197           136.942          321.465       72.109     442.144    2696.644       604.891     3708.974

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	15.120	3833.0	5576816.0
m-quic->m-quic	server	19.736	6427.0	5730320.0
quic-go->quic-go	client	27.982	27896.0	2456344.0
quic-go->quic-go	server	27.885	14196.0	2018072.0
m-quic->quic-go	client	15.439	2620.0	5536800.0
m-quic->quic-go	server	26.230	13739.0	1858120.0
quic-go->m-quic	client	30.584	26776.0	2591336.0
quic-go->m-quic	server	24.297	6669.0	5748176.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  15.120  3833.0   5576816.0
m-quic->m-quic    server  19.736  6427.0   5730320.0
quic-go->quic-go  client  27.982  27896.0  2456344.0
quic-go->quic-go  server  27.885  14196.0  2018072.0
m-quic->quic-go   client  15.439  2620.0   5536800.0
m-quic->quic-go   server  26.230  13739.0  1858120.0
quic-go->m-quic   client  30.584  26776.0  2591336.0
quic-go->m-quic   server  24.297  6669.0   5748176.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	338
quic-go->quic-go	server	1441	1441	7967
m-quic->quic-go	client	36	1452	-
m-quic->quic-go	server	1441	1441	7899
quic-go->m-quic	client	38	1441	265
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           338
quic-go->quic-go  server  1441            1441           7967
m-quic->quic-go   client  36              1452           -
m-quic->quic-go   server  1441            1441           7899
quic-go->m-quic   client  38              1441           265
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	76065071	7.254	49127054	4.685
m-quic->m-quic	server	126458294	12.060	100667796	9.600
quic-go->quic-go	client	114388880	10.909	88684821	8.458
quic-go->quic-go	server	112248203	10.705	87446413	8.340
m-quic->quic-go	client	75527582	7.203	48556390	4.631
m-quic->quic-go	server	112077922	10.689	87220760	8.318
quic-go->m-quic	client	112591559	10.738	86836542	8.281
quic-go->m-quic	server	123244884	11.754	97647571	9.312

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  76065071   7.254       49127054   4.685
m-quic->m-quic    server  126458294  12.060      100667796  9.600
quic-go->quic-go  client  114388880  10.909      88684821   8.458
quic-go->quic-go  server  112248203  10.705      87446413   8.340
m-quic->quic-go   client  75527582   7.203       48556390   4.631
m-quic->quic-go   server  112077922  10.689      87220760   8.318
quic-go->m-quic   client  112591559  10.738      86836542   8.281
quic-go->m-quic   server  123244884  11.754      97647571   9.312
```

</details>

<details>
<summary>cd57bd4 quicbench</summary>

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3193842	3190516	-
memory	handshake	server	2692464	2689844	-
memory	download	client	4509541	4454032	4.301
memory	download	server	4378356	4315703	4.176
memory	download	total	8844503	8770547	8.435
loopback	handshake	client	3404102	3359863	-
loopback	handshake	server	2988103	2928044	-
loopback	download	client	5351569	5205501	5.104
loopback	download	server	5120683	5044196	4.883
loopback	download	total	10473055	10291974	9.988
loopback-jumbo	handshake	client	3395637	3302348	-
loopback-jumbo	handshake	server	3013125	2937189	-
loopback-jumbo	download	client	3727750	3653418	3.555
loopback-jumbo	download	server	3897642	3542940	3.717
loopback-jumbo	download	total	7697881	7196358	7.341
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

</details>

<details>
<summary>cd57bd4 bench/transfer10m.sh</summary>

```text
date: 2026-11-18T10:57:14-08:00
commit: cd57bd47bba951a618630c23ff7af1d9a2fbd71c
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 10:57:14 up  4:28,  0 users,  load average: 6.45, 5.89, 4.47
m-quic->m-quic native end: 10:57:14 up  4:28,  0 users,  load average: 6.45, 5.89, 4.47
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 10:57:14 up  4:28,  0 users,  load average: 6.45, 5.89, 4.47
quic-go->quic-go native end: 10:57:15 up  4:28,  0 users,  load average: 6.45, 5.89, 4.47
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 10:57:15 up  4:28,  0 users,  load average: 6.45, 5.89, 4.47
m-quic->quic-go native end: 10:57:17 up  4:28,  0 users,  load average: 6.18, 5.84, 4.46
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 10:57:17 up  4:28,  0 users,  load average: 6.18, 5.84, 4.46
quic-go->m-quic native end: 10:57:19 up  4:28,  0 users,  load average: 6.18, 5.84, 4.46
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 10:57:19 up  4:28,  0 users,  load average: 6.18, 5.84, 4.46
m-quic->m-quic Callgrind client end: 10:57:20 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
m-quic->m-quic Callgrind server start: 10:57:20 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
m-quic->m-quic Callgrind server end: 10:57:22 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
quic-go->quic-go Callgrind client start: 10:57:22 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
quic-go->quic-go Callgrind client end: 10:57:24 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
quic-go->quic-go Callgrind server start: 10:57:24 up  4:28,  0 users,  load average: 6.00, 5.81, 4.46
quic-go->quic-go Callgrind server end: 10:57:26 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
m-quic->quic-go Callgrind client start: 10:57:26 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
m-quic->quic-go Callgrind client end: 10:57:28 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
m-quic->quic-go Callgrind server start: 10:57:28 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
m-quic->quic-go Callgrind server end: 10:57:30 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
quic-go->m-quic Callgrind client start: 10:57:30 up  4:28,  0 users,  load average: 6.32, 5.88, 4.49
quic-go->m-quic Callgrind client end: 10:57:32 up  4:28,  0 users,  load average: 6.30, 5.88, 4.50
quic-go->m-quic Callgrind server start: 10:57:32 up  4:28,  0 users,  load average: 6.30, 5.88, 4.50
quic-go->m-quic Callgrind server end: 10:57:33 up  4:29,  0 users,  load average: 6.30, 5.88, 4.50

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	13.640	11.608	15.624	12.114	10.284	13.837	733.127	640.047	861.472	6149.911	5369.100	7226.552
quic-go->quic-go	19.340	15.370	24.629	17.892	14.195	22.579	517.061	406.030	650.626	4337.424	3406.026	5457.849
m-quic->quic-go	18.066	16.018	30.291	15.960	14.434	28.567	553.526	330.132	624.286	4643.311	2769.346	5236.887
quic-go->m-quic	22.130	18.181	28.273	20.624	16.746	26.594	451.876	353.690	550.026	3790.609	2966.965	4613.950

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    13.640          11.608       15.624       12.114              10.284           13.837           733.127       640.047    861.472    6149.911       5369.100    7226.552
quic-go->quic-go  19.340          15.370       24.629       17.892              14.195           22.579           517.061       406.030    650.626    4337.424       3406.026    5457.849
m-quic->quic-go   18.066          16.018       30.291       15.960              14.434           28.567           553.526       330.132    624.286    4643.311       2769.346    5236.887
quic-go->m-quic   22.130          18.181       28.273       20.624              16.746           26.594           451.876       353.690    550.026    3790.609       2966.965    4613.950

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	13.278	2352.0	5456400.0
m-quic->m-quic	server	15.820	2040.0	5477344.0
quic-go->quic-go	client	28.650	27310.0	2108040.0
quic-go->quic-go	server	27.901	13649.0	1935328.0
m-quic->quic-go	client	13.960	2561.0	5467360.0
m-quic->quic-go	server	26.741	13169.0	1613888.0
quic-go->m-quic	client	31.239	27494.0	3091208.0
quic-go->m-quic	server	19.661	2231.0	5490328.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  13.278  2352.0   5456400.0
m-quic->m-quic    server  15.820  2040.0   5477344.0
quic-go->quic-go  client  28.650  27310.0  2108040.0
quic-go->quic-go  server  27.901  13649.0  1935328.0
m-quic->quic-go   client  13.960  2561.0   5467360.0
m-quic->quic-go   server  26.741  13169.0  1613888.0
quic-go->m-quic   client  31.239  27494.0  3091208.0
quic-go->m-quic   server  19.661  2231.0   5490328.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	259
quic-go->quic-go	server	1435	1435	7899
m-quic->quic-go	client	36	1452	-
m-quic->quic-go	server	1441	1441	7920
quic-go->m-quic	client	38	1441	252
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           259
quic-go->quic-go  server  1435            1435           7899
m-quic->quic-go   client  36              1452           -
m-quic->quic-go   server  1441            1441           7920
quic-go->m-quic   client  38              1441           252
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	73727373	7.031	47500179	4.530
m-quic->m-quic	server	72810235	6.944	47251942	4.506
quic-go->quic-go	client	113751250	10.848	88024540	8.395
quic-go->quic-go	server	114513988	10.921	89606306	8.546
m-quic->quic-go	client	75763879	7.225	50107794	4.779
m-quic->quic-go	server	112817797	10.759	87917050	8.384
quic-go->m-quic	client	110734385	10.560	84993229	8.106
quic-go->m-quic	server	74657632	7.120	49055277	4.678

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  73727373   7.031       47500179   4.530
m-quic->m-quic    server  72810235   6.944       47251942   4.506
quic-go->quic-go  client  113751250  10.848      88024540   8.395
quic-go->quic-go  server  114513988  10.921      89606306   8.546
m-quic->quic-go   client  75763879   7.225       50107794   4.779
m-quic->quic-go   server  112817797  10.759      87917050   8.384
quic-go->m-quic   client  110734385  10.560      84993229   8.106
quic-go->m-quic   server  74657632   7.120       49055277   4.678
```

</details>

<details>
<summary>Interleaved native 10 MiB comparison, 15 measured pairs</summary>

```text
1 base 14617883 13677000 14983000
1 verified 13037189 14261000 16000000
2 verified 14081848 13966000 16084000
2 base 16825906 14233000 16376000
3 base 13170318 13588000 16026000
3 verified 13228441 13504000 16218000
4 verified 12465706 13464000 16538000
4 base 16555638 14425000 22314000
5 base 12294115 12951000 14775000
5 verified 18555652 18816000 19421000
6 verified 17952172 13941000 20020000
6 base 12995576 14248000 15940000
7 base 15390505 15336000 18150000
7 verified 12740825 14235000 15320000
8 verified 16680349 18540000 17240000
8 base 12776807 13501000 15429000
9 base 13096467 13045000 16005000
9 verified 12171706 13870000 16648000
10 verified 11015662 12616000 13749000
10 base 15358608 14168000 18298000
11 base 13200981 13982000 16088000
11 verified 13523292 14173000 16032000
12 verified 12919764 14189000 15096000
12 base 16127033 14839000 17921000
13 base 15670900 13260000 18536000
13 verified 16198985 17344000 20642000
14 verified 12436421 12951000 15993000
14 base 15935565 13492000 17360000
15 base 12617649 13553000 14992000
15 verified 14075992 13517000 15997000
base 5738.593 4985.531 6823.271
verified 6341.343 4520.783 7615.165
```

</details>

<details>
<summary>go build ./... && go vet ./... && go test -count=1 ./... && go test -race -count=1 ./...</summary>

```text
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench10	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicclient	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicserver	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/hq	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/callgrind	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/perfcount	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/internal/sim	0.184s
?   	origin.cursor.com/marcopolo/m-quic/internal/testutil	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/tlsinterop	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/interop/peer	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/quic	0.470s
ok  	origin.cursor.com/marcopolo/m-quic/udp	0.465s
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicbench10	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicclient	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/cmd/quicserver	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/hq	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/callgrind	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/perfcount	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/internal/sim	1.586s
?   	origin.cursor.com/marcopolo/m-quic/internal/testutil	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/internal/tlsinterop	[no test files]
?   	origin.cursor.com/marcopolo/m-quic/interop/peer	[no test files]
ok  	origin.cursor.com/marcopolo/m-quic/quic	2.446s
ok  	origin.cursor.com/marcopolo/m-quic/udp	1.561s
```

</details>

<details>
<summary>Shaped link, pacing and zero-allocation tests</summary>

```text
=== RUN   TestSteadyStateAllocs
=== RUN   TestSteadyStateAllocs/TLS_AES_128_GCM_SHA256
    alloc_test.go:99: 0 allocations per send, loss, retransmit, receive and ACK cycle
=== RUN   TestSteadyStateAllocs/TLS_AES_256_GCM_SHA384
    alloc_test.go:99: 0 allocations per send, loss, retransmit, receive and ACK cycle
=== RUN   TestSteadyStateAllocs/TLS_CHACHA20_POLY1305_SHA256
    alloc_test.go:99: 0 allocations per send, loss, retransmit, receive and ACK cycle
--- PASS: TestSteadyStateAllocs (0.02s)
    --- PASS: TestSteadyStateAllocs/TLS_AES_128_GCM_SHA256 (0.00s)
    --- PASS: TestSteadyStateAllocs/TLS_AES_256_GCM_SHA384 (0.00s)
    --- PASS: TestSteadyStateAllocs/TLS_CHACHA20_POLY1305_SHA256 (0.02s)
=== RUN   TestEstablishedAllocs
=== RUN   TestEstablishedAllocs/direct
    established_test.go:200: 0 allocations per established bidirectional send/receive cycle
=== RUN   TestEstablishedAllocs/endpoint
    established_test.go:200: 0 allocations per established bidirectional send/receive cycle
--- PASS: TestEstablishedAllocs (0.02s)
    --- PASS: TestEstablishedAllocs/direct (0.02s)
    --- PASS: TestEstablishedAllocs/endpoint (0.00s)
=== RUN   TestReceiveWindowGrowthAllocs
--- PASS: TestReceiveWindowGrowthAllocs (0.00s)
=== RUN   TestRunnerGoodput
=== RUN   TestRunnerGoodput/default
    goodput_test.go:170: goodput=9.491644112 Mbit/s elapsed_ns=8837887200 bytes=10485760 lost=86 client_ack_packets=3734 stream_window=1048576 connection_window=8388608
=== RUN   TestRunnerGoodput/small_initial
    goodput_test.go:170: goodput=9.450920156 Mbit/s elapsed_ns=8875969600 bytes=10485760 lost=41 client_ack_packets=3754 stream_window=524288 connection_window=524288
=== RUN   TestRunnerGoodput/periodic_loss
    goodput_test.go:170: goodput=9.491645830 Mbit/s elapsed_ns=8837885600 bytes=10485760 lost=89 client_ack_packets=3737 stream_window=1048576 connection_window=8388608
--- PASS: TestRunnerGoodput (0.14s)
    --- PASS: TestRunnerGoodput/default (0.04s)
    --- PASS: TestRunnerGoodput/small_initial (0.05s)
    --- PASS: TestRunnerGoodput/periodic_loss (0.04s)
=== RUN   TestPacingDeadline
--- PASS: TestPacingDeadline (0.00s)
=== RUN   TestPacingFastPath
--- PASS: TestPacingFastPath (0.00s)
=== RUN   TestPMTUOutstandingProbeAllocs
--- PASS: TestPMTUOutstandingProbeAllocs (0.00s)
PASS
ok  	origin.cursor.com/marcopolo/m-quic/quic	0.190s
```

</details>

<details>
<summary>interop/run-local.sh</summary>

```text
Logs and fixtures: /tmp/quic-interop.hqUAeCju
date=2026-11-18T18:57:26Z commit=cd57bd47bba951a618630c23ff7af1d9a2fbd71c
quicly=e3aa7e94d31118765e712c67af638e4299fee557 quinn-interop=82c845f6e5399ef15fac217ba2799c2a233d875b quinn=0.11.4@c26e8cd2f781e2cf83aa6cac09fd051ddc25a4e8 quic-go=v0.65.0@aa265c3fc6489e3bfa8071b333be95e0e887a51d
client -> server	handshake	transfer	multiplexing	chacha20	retry	resumption	zerortt	keyupdate	v2	http3	close	transfer-lossy
ours -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
ours -> quicly	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quicly -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quinn	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quinn -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quic-go	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
quic-go -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
```

</details>

## Historical runner goodput, delayed ACKs, and pacing

Measured on November 18, 2026 at `fc573659996f967df4187649b0399862095bcd4c`. The runner now uses the default receive windows. Smaller configured windows can grow within the receive capacity. Application ACKs use a two-packet threshold and a 25 ms timer, and established sends are paced.

### Shaped in-memory link

The test transfers 10 MiB over a 10 Mbit/s link with 15 ms propagation each way and 25 packet waiting slots per direction. Goodput is measured from the start of the request to the last application byte and FIN. The baseline used the same simulator against `2a542eb`, with the throughput assertion disabled so it could report the original runner configuration.

| Revision and configuration | Goodput (Mbit/s) | Elapsed (ns) | Dropped packets | Client packets carrying ACK | Final stream window (bytes) | Final connection window (bytes) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before, runner 32 KiB initial stream window | 4.371093033 | 19191099200 | 0 | 7670 | 32768 | 65536 |
| Before, default windows | 9.494165608 | 8835540000 | 82 | 7468 | 1048576 | 8388608 |
| After, runner default windows | 9.489102924 | 8840253992 | 84 | 3771 | 1048576 | 8388608 |
| After, 32 KiB initial stream window | 9.443885531 | 8882581192 | 96 | 3782 | 524288 | 524288 |
| After, default windows with a forward drop every 900 packets | 9.484326610 | 8844705950 | 87 | 3774 | 1048576 | 8388608 |

The original runner configuration hit its stream flow-control limit with zero packet drops. Using default windows or growing the 32 KiB window both let the transfer fill the bottleneck queue. With default windows on both revisions, the updated client sent 3771 packets carrying ACKs, compared with 7468 before.

Compared with the bounded-window baseline below, median instructions per download byte rose from 8.459 to 8.854 in memory, from 10.429 to 14.571 on loopback, and from 7.403 to 9.766 on jumbo loopback. In the 10 MiB native loopback run, m-quic to m-quic median wall goodput fell from 5188.634 to 3707.677 Mbit/s. Its server transfer-window instruction count rose from 70786796 to 100288590. The shaped-link and native loopback runs measure different workloads. The native results include pacing timers and socket batching.

### `go run ./cmd/quicbench -counter=auto -n 15`

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3195789	3191849	-
memory	handshake	server	2693086	2688522	-
memory	download	client	4668754	4614728	4.452
memory	download	server	4647568	4594515	4.432
memory	download	total	9284438	9209432	8.854
loopback	handshake	client	3401702	3333143	-
loopback	handshake	server	3007314	2941169	-
loopback	download	client	6343836	6042442	6.050
loopback	download	server	8990446	8804555	8.574
loopback	download	total	15278956	15062214	14.571
loopback-jumbo	handshake	client	3425956	3400920	-
loopback-jumbo	handshake	server	2991367	2908859	-
loopback-jumbo	download	client	4641952	4504096	4.427
loopback-jumbo	download	server	5604785	5328226	5.345
loopback-jumbo	download	total	10240519	9832322	9.766
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

### `bench/transfer10m.sh`

```text
date: 2026-11-18T10:34:51-08:00
commit: fc573659996f967df4187649b0399862095bcd4c
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 10:34:51 up  4:06,  0 users,  load average: 3.81, 3.45, 3.33
m-quic->m-quic native end: 10:34:52 up  4:06,  0 users,  load average: 3.81, 3.45, 3.33
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 10:34:52 up  4:06,  0 users,  load average: 3.81, 3.45, 3.33
quic-go->quic-go native end: 10:34:52 up  4:06,  0 users,  load average: 3.81, 3.45, 3.33
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 10:34:52 up  4:06,  0 users,  load average: 3.81, 3.45, 3.33
m-quic->quic-go native end: 10:34:54 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 10:34:54 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
quic-go->m-quic native end: 10:34:56 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 10:34:56 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
m-quic->m-quic Callgrind client end: 10:34:58 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
m-quic->m-quic Callgrind server start: 10:34:58 up  4:06,  0 users,  load average: 3.67, 3.43, 3.32
m-quic->m-quic Callgrind server end: 10:34:59 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
quic-go->quic-go Callgrind client start: 10:34:59 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
quic-go->quic-go Callgrind client end: 10:35:01 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
quic-go->quic-go Callgrind server start: 10:35:01 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
quic-go->quic-go Callgrind server end: 10:35:03 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
m-quic->quic-go Callgrind client start: 10:35:03 up  4:06,  0 users,  load average: 3.61, 3.42, 3.32
m-quic->quic-go Callgrind client end: 10:35:04 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
m-quic->quic-go Callgrind server start: 10:35:04 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
m-quic->quic-go Callgrind server end: 10:35:06 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
quic-go->m-quic Callgrind client start: 10:35:06 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
quic-go->m-quic Callgrind client end: 10:35:08 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
quic-go->m-quic Callgrind server start: 10:35:08 up  4:06,  0 users,  load average: 3.56, 3.41, 3.32
quic-go->m-quic Callgrind server end: 10:35:10 up  4:06,  0 users,  load average: 3.52, 3.40, 3.32

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	22.625	19.753	30.732	20.769	18.254	28.993	441.990	325.396	506.258	3707.677	2729.618	4246.799
quic-go->quic-go	17.842	16.313	26.299	16.147	14.786	24.404	560.490	380.248	612.997	4701.727	3189.749	5142.195
m-quic->quic-go	18.538	17.565	26.275	16.436	15.642	23.654	539.431	380.596	569.321	4525.073	3192.669	4775.812
quic-go->m-quic	24.872	20.974	38.733	22.973	19.264	36.980	402.051	258.180	476.788	3372.652	2165.771	3999.591

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    22.625          19.753       30.732       20.769              18.254           28.993           441.990       325.396    506.258    3707.677       2729.618    4246.799
quic-go->quic-go  17.842          16.313       26.299       16.147              14.786           24.404           560.490       380.248    612.997    4701.727       3189.749    5142.195
m-quic->quic-go   18.538          17.565       26.275       16.436              15.642           23.654           539.431       380.596    569.321    4525.073       3192.669    4775.812
quic-go->m-quic   24.872          20.974       38.733       22.973              19.264           36.980           402.051       258.180    476.788    3372.652       2165.771    3999.591

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	18.062	3937.0	5576648.0
m-quic->m-quic	server	25.404	6264.0	5727128.0
quic-go->quic-go	client	30.630	27283.0	2131400.0
quic-go->quic-go	server	29.905	13477.0	1850952.0
m-quic->quic-go	client	16.425	2724.0	5541696.0
m-quic->quic-go	server	31.809	12921.0	1474480.0
quic-go->m-quic	client	35.506	27006.0	2447568.0
quic-go->m-quic	server	25.403	6468.0	5741232.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  18.062  3937.0   5576648.0
m-quic->m-quic    server  25.404  6264.0   5727128.0
quic-go->quic-go  client  30.630  27283.0  2131400.0
quic-go->quic-go  server  29.905  13477.0  1850952.0
m-quic->quic-go   client  16.425  2724.0   5541696.0
m-quic->quic-go   server  31.809  12921.0  1474480.0
quic-go->m-quic   client  35.506  27006.0  2447568.0
quic-go->m-quic   server  25.403  6468.0   5741232.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	249
quic-go->quic-go	server	1441	1441	8399
m-quic->quic-go	client	36	1452	-
m-quic->quic-go	server	1441	1441	7847
quic-go->m-quic	client	38	1441	325
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           249
quic-go->quic-go  server  1441            1441           8399
m-quic->quic-go   client  36              1452           -
m-quic->quic-go   server  1441            1441           7847
quic-go->m-quic   client  38              1441           325
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	74933013	7.146	48063529	4.584
m-quic->m-quic	server	125921619	12.009	100288590	9.564
quic-go->quic-go	client	113702770	10.844	88006053	8.393
quic-go->quic-go	server	112320342	10.712	87449555	8.340
m-quic->quic-go	client	75500602	7.200	48570241	4.632
m-quic->quic-go	server	112426659	10.722	87585409	8.353
quic-go->m-quic	client	112307428	10.710	86510133	8.250
quic-go->m-quic	server	125050713	11.926	99289107	9.469

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  74933013   7.146       48063529   4.584
m-quic->m-quic    server  125921619  12.009      100288590  9.564
quic-go->quic-go  client  113702770  10.844      88006053   8.393
quic-go->quic-go  server  112320342  10.712      87449555   8.340
m-quic->quic-go   client  75500602   7.200       48570241   4.632
m-quic->quic-go   server  112426659  10.722      87585409   8.353
quic-go->m-quic   client  112307428  10.710      86510133   8.250
quic-go->m-quic   server  125050713  11.926      99289107   9.469
```

## Historical bounded stream windows

Measured on November 18, 2026 at `184dfa9110ce3e58fa66fba15b16b504e50fce43`. The transport and HQ endpoints used their default 1 MiB stream rings. The 10 MiB workload kept the existing 1,452-byte UDP payload cap. The targeted Docker interoperability runner was active on the host during measurement.

### `go run ./cmd/quicbench -counter=auto -n 15`

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3202372	3196637	-
memory	handshake	server	2698750	2692128	-
memory	download	client	4428588	4428380	4.223
memory	download	server	4406949	4353151	4.203
memory	download	total	8869506	8781533	8.459
loopback	handshake	client	3414022	3325121	-
loopback	handshake	server	2995310	2933592	-
loopback	download	client	5394716	5297554	5.145
loopback	download	server	5541102	5396134	5.284
loopback	download	total	10935566	10774087	10.429
loopback-jumbo	handshake	client	3407592	3326712	-
loopback-jumbo	handshake	server	3007044	2946517	-
loopback-jumbo	download	client	3795235	3721213	3.619
loopback-jumbo	download	server	3994919	3712645	3.810
loopback-jumbo	download	total	7762427	7489831	7.403
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1446	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

### `bench/transfer10m.sh`

```text
date: 2026-11-18T09:29:21-08:00
commit: 184dfa9110ce3e58fa66fba15b16b504e50fce43
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 09:29:21 up  3:00,  0 users,  load average: 5.42, 4.95, 4.07
m-quic->m-quic native end: 09:29:21 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 09:29:21 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
quic-go->quic-go native end: 09:29:22 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 09:29:22 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
m-quic->quic-go native end: 09:29:24 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 09:29:24 up  3:00,  0 users,  load average: 5.55, 4.98, 4.08
quic-go->m-quic native end: 09:29:26 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 09:29:26 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
m-quic->m-quic Callgrind client end: 09:29:28 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
m-quic->m-quic Callgrind server start: 09:29:28 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
m-quic->m-quic Callgrind server end: 09:29:29 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
quic-go->quic-go Callgrind client start: 09:29:29 up  3:00,  0 users,  load average: 5.66, 5.02, 4.10
quic-go->quic-go Callgrind client end: 09:29:31 up  3:00,  0 users,  load average: 6.25, 5.15, 4.15
quic-go->quic-go Callgrind server start: 09:29:31 up  3:00,  0 users,  load average: 6.25, 5.15, 4.15
quic-go->quic-go Callgrind server end: 09:29:33 up  3:01,  0 users,  load average: 6.25, 5.15, 4.15
m-quic->quic-go Callgrind client start: 09:29:33 up  3:01,  0 users,  load average: 6.25, 5.15, 4.15
m-quic->quic-go Callgrind client end: 09:29:34 up  3:01,  0 users,  load average: 6.25, 5.15, 4.15
m-quic->quic-go Callgrind server start: 09:29:34 up  3:01,  0 users,  load average: 6.25, 5.15, 4.15
m-quic->quic-go Callgrind server end: 09:29:36 up  3:01,  0 users,  load average: 6.39, 5.20, 4.17
quic-go->m-quic Callgrind client start: 09:29:36 up  3:01,  0 users,  load average: 6.39, 5.20, 4.17
quic-go->m-quic Callgrind client end: 09:29:38 up  3:01,  0 users,  load average: 6.39, 5.20, 4.17
quic-go->m-quic Callgrind server start: 09:29:38 up  3:01,  0 users,  load average: 6.39, 5.20, 4.17
quic-go->m-quic Callgrind server end: 09:29:39 up  3:01,  0 users,  load average: 6.39, 5.20, 4.17

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	16.167	13.196	22.103	14.405	11.496	20.679	618.533	452.424	757.792	5188.634	3795.206	6356.818
quic-go->quic-go	26.044	21.732	60.448	24.672	20.465	59.152	383.964	165.432	460.160	3220.920	1387.745	3860.105
m-quic->quic-go	24.422	15.905	30.310	22.980	14.191	28.335	409.462	329.928	628.727	3434.820	2767.639	5274.147
quic-go->m-quic	33.352	25.195	56.093	32.048	23.406	54.474	299.832	178.275	396.900	2515.170	1495.481	3329.443

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    16.167          13.196       22.103       14.405              11.496           20.679           618.533       452.424    757.792    5188.634       3795.206    6356.818
quic-go->quic-go  26.044          21.732       60.448       24.672              20.465           59.152           383.964       165.432    460.160    3220.920       1387.745    3860.105
m-quic->quic-go   24.422          15.905       30.310       22.980              14.191           28.335           409.462       329.928    628.727    3434.820       2767.639    5274.147
quic-go->m-quic   33.352          25.195       56.093       32.048              23.406           54.474           299.832       178.275    396.900    2515.170       1495.481    3329.443

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	13.946	2553.0	5534488.0
m-quic->m-quic	server	17.608	2564.0	5565272.0
quic-go->quic-go	client	28.521	28082.0	2601688.0
quic-go->quic-go	server	28.793	14150.0	2170128.0
m-quic->quic-go	client	13.125	2755.0	5542384.0
m-quic->quic-go	server	23.983	13526.0	1656760.0
quic-go->m-quic	client	28.857	27274.0	2878664.0
quic-go->m-quic	server	20.062	2648.0	5576336.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  13.946  2553.0   5534488.0
m-quic->m-quic    server  17.608  2564.0   5565272.0
quic-go->quic-go  client  28.521  28082.0  2601688.0
quic-go->quic-go  server  28.793  14150.0  2170128.0
m-quic->quic-go   client  13.125  2755.0   5542384.0
m-quic->quic-go   server  23.983  13526.0  1656760.0
quic-go->m-quic   client  28.857  27274.0  2878664.0
quic-go->m-quic   server  20.062  2648.0   5576336.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	406
quic-go->quic-go	server	1441	1441	7852
m-quic->quic-go	client	32	1452	-
m-quic->quic-go	server	1441	1441	8922
quic-go->m-quic	client	38	1441	285
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           406
quic-go->quic-go  server  1441            1441           7852
m-quic->quic-go   client  32              1452           -
m-quic->quic-go   server  1441            1441           8922
quic-go->m-quic   client  38              1441           285
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	74023359	7.059	47054055	4.487
m-quic->m-quic	server	96542804	9.207	70786796	6.751
quic-go->quic-go	client	114178616	10.889	88346575	8.425
quic-go->quic-go	server	114791277	10.947	89855584	8.569
m-quic->quic-go	client	76201644	7.267	49174145	4.690
m-quic->quic-go	server	113245883	10.800	88265718	8.418
quic-go->m-quic	client	110355088	10.524	84571335	8.065
quic-go->m-quic	server	86011754	8.203	60268943	5.748

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  74023359   7.059       47054055   4.487
m-quic->m-quic    server  96542804   9.207       70786796   6.751
quic-go->quic-go  client  114178616  10.889      88346575   8.425
quic-go->quic-go  server  114791277  10.947      89855584   8.569
m-quic->quic-go   client  76201644   7.267       49174145   4.690
m-quic->quic-go   server  113245883  10.800      88265718   8.418
quic-go->m-quic   client  110355088  10.524      84571335   8.065
quic-go->m-quic   server  86011754   8.203       60268943   5.748
```

## Measurement boundaries

- **Memory** records a complete two-sided handshake and hq-format 1 MiB transfer using simulated time. Each measured worker replays only one side from that transcript, using the original timestamps and batches. The handshake phase ends after the round in which both endpoints confirm. A confirmation batch can already carry a probe, and the download phase includes any remaining discovery. Both role replays check every outbound datagram for byte equality, including handshake ciphertext, and the client checks all 1 MiB of plaintext. The timer, receive, send, and stream calls run inside the window along with the small replay driver. The fixture, transcript decoding, per-phase output buffers, and replay comparisons sit outside the window. The download opens a fresh stream on the established connection and includes first-use stream buffer allocation.
- **Loopback** runs isolated client and server workers on real IPv4 loopback UDP sockets. Socket creation and fixture generation precede measurement. The server uses the production endpoint loop in one-connection mode. The handshake window includes connection construction, endpoint and adapter setup, and all TLS operations. The client switches phases at HANDSHAKE_DONE and the server switches after sending confirmation. The windows include userspace UDP batching, deadline handling and hq work. The client flushes its final ACK and drives the closing period. The single-transfer server drives closing or draining after the final response is acknowledged. Kernel-side syscall and network processing execute outside the counted guest userspace.
- Both paths use TLS 1.3 with X25519, an Ed25519 certificate, and a fixed certificate verification time. The memory fixture supplies seeded randomness with a separate response to Go's optional one-byte RNG probe. Go 1.27 requires `GODEBUG=cryptocustomrand=1` to use that reader for X25519. The default hybrid exchange uses process-global randomness, so the harness explicitly selects X25519. Workers use one Go scheduler processor with automatic GC and asynchronous preemption disabled to reduce runtime variation and avoid Callgrind's signal handling failure. The fixture is for measurement only.

## Counters
Valgrind Callgrind Ir (executed user-space instructions) is the official instruction metric for this project. The perf_event backend is retained for bare-metal comparison only.

- `-counter=auto` uses Callgrind on amd64 when Valgrind is on PATH and otherwise uses elapsed time. The pre-DPLPMTUD harness tried the hardware event first. Select a backend directly with `-counter=perf|callgrind|time`. Explicit counter errors fail the run.
- **Callgrind** runs a worker with instrumentation initially disabled. The amd64 Valgrind client-request ABI starts instrumentation, dumps the process-wide `Ir` events and resets counters at each phase boundary, then stops instrumentation. The workers collect all threads, including the standard library's TLS handshake goroutine. Callgrind reports executed guest userspace instructions. Runtime and socket scheduling can change the work performed between samples.
- **Perf** opens a pinned `PERF_TYPE_HARDWARE / PERF_COUNT_HW_INSTRUCTIONS` event on the stopped single-threaded worker launcher before exec. Worker threads inherit it, including threads scheduled for TLS. The parent gates it over the two windows at pipe handshakes, and kernel and hypervisor work is excluded. This includes a small amount of userspace synchronization at both boundaries. The VM has no hardware PMU, so the inherited hardware path could not be exercised here.
- **Time** measures each worker's elapsed window and includes socket waits. The sum of client and server times can exceed the transfer's wall-clock time.

## Historical dPLPMTUD benchmark comparison

The original before and after runs used `quicbench -counter=auto -n 15` on 2026-11-18 UTC with Go 1.27.3 linux/amd64, Valgrind 3.24.0 and Linux 6.12.113+. The loopback interface MTU was 65,536 bytes. The after harness models a 1,500-byte IPv6 path in memory, corresponding to a 1,452-byte UDP payload ceiling. Loopback uses the discovered payload size with local caps of 1,452 and 9,000 bytes. The packet-size columns report the largest outgoing UDP datagram per role and phase, and the final PLPMTU. A range spans the observed per-run maxima. Loopback packet-size observation runs inside the counted windows. In the original DPLPMTUD run below, memory settled discovery before switching to the download phase. The loopback phase boundary remains handshake confirmation, so discovery can continue during the download.

### Before DPLPMTUD

Measured rename commit `ddf3e712675ec76073f0dfee735687ccf6211b04`. Both paths used a fixed outgoing limit of 1,452 bytes. The original 15-iteration harness did not print packet sizes. A separate one-iteration sizing run of that transport observed maximum handshake and download datagrams of 1,200 and 44 bytes for the memory client, 1,200 and 1,443 for the memory server, 1,200 and 53 for the loopback client, and 1,200 and 1,443 for the loopback server.

```text
perf unavailable: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3255062	3253101	-
memory	handshake	server	2807040	2800562	-
memory	download	client	4491621	4464143	4.284
memory	download	server	4367659	4346129	4.165
memory	download	total	8878478	8810272	8.467
loopback	handshake	client	3449652	3381239	-
loopback	handshake	server	3017524	2949120	-
loopback	download	client	5315931	5250096	5.070
loopback	download	server	5550845	5464161	5.294
loopback	download	total	10882624	10744507	10.378
```

### After DPLPMTUD

Measured commit `06bda3a072544821e30e617cf29063ac2cd76546`.

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3457449	3456599	-
memory	handshake	server	3010253	3003313	-
memory	download	client	4501226	4473017	4.293
memory	download	server	4439477	4399464	4.234
memory	download	total	8939835	8898485	8.526
loopback	handshake	client	3552359	3455881	-
loopback	handshake	server	3055190	2940727	-
loopback	download	client	5501006	5391865	5.246
loopback	download	server	5800384	5675887	5.532
loopback	download	total	11315132	11067752	10.791
loopback-jumbo	handshake	client	3555265	3471078	-
loopback-jumbo	handshake	server	3048351	2960092	-
loopback-jumbo	download	client	4468462	4387753	4.261
loopback-jumbo	download	server	4698310	4510271	4.481
loopback-jumbo	download	total	9210030	8945253	8.783
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1452	44	1452
memory	server	1452	1443	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

### Handshake regression analysis

A fresh single-iteration Callgrind run with profiles at `ddf3e71` and `06bda3a` reproduced the increase. Sample 1 grew from 3,255,226 to 3,457,426 Ir on the client and from 2,801,105 to 3,012,397 Ir on the server. The table uses `callgrind_annotate --inclusive=no --show-percs=no --threshold=100 --auto=no` on `memory-1-{client,server}.1` from each revision, summing symbol rows across source files and duplicate symbol suffixes.

| Function | Client before | Client after | Client delta | Server before | Server after | Server delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `(*reader).v` | 51,990 | 174,378 | +122,388 | 97,157 | 219,310 | +122,153 |
| `(*Conn).framesAt` | 21,632 | 73,708 | +52,076 | 40,666 | 92,681 | +52,015 |
| `gcm.gcmAesEnc.abi0` | 6,162 | 12,774 | +6,612 | 4,352 | 11,120 | +6,768 |
| `gcm.gcmAesDec.abi0` | 4,259 | 10,866 | +6,607 | 6,018 | 12,470 | +6,452 |
| `(*Conn).sendPacket` | 16,996 | 20,776 | +3,780 | 9,890 | 13,151 | +3,261 |
| `(*Conn).receivePacket` | 1,636 | 3,672 | +2,036 | 2,384 | 3,911 | +1,527 |

The parser accounts for +174,464 client Ir and +174,168 server Ir. Each side received a 1,200-byte base probe and a 1,452-byte ceiling probe after confirmation. Each probe encodes one PING followed by a long run of PADDING. The old parser decoded each zero as a separate frame type. The AES-GCM and packet-processing increases reflect the additional protected probes and ACKs. The old memory phase's `Pending()` check waited for discovery to settle.

Running the same annotation with `--inclusive=yes` puts the growth on the receive path. Inclusive `Receive` grew by 388,936 Ir on the client and 386,419 on the server. Inclusive `framesAt` grew by 376,588 and 375,542 Ir. These overlapping call trees include work on other goroutines when TLS yields, so the exclusive figures quantify the individual function costs.

The fix skips ordinary zero PADDING in eight-byte chunks and retains variable-length decoding for other encodings. A control build of the fix with the original memory boundary still counted discovery and measured 3,225,264 client Ir and 2,705,611 server Ir in sample 1. The combined exclusive parser costs fell by 236,266 and 298,001 Ir in that control, including savings on Initial PADDING. Probe encryption, authentication, and acknowledgment still cost instructions. The new boundary counts confirmation and any probes sent in the same round, and the download phase counts subsequent discovery.

### Probe convergence

The search already bisected at byte precision and retried a failed candidate up to three times. The exact ceiling is still tried first. After a failed ceiling, the search bisects over eight-byte candidates. This leaves at most seven bytes below the largest usable payload on a stable path without incidental probe loss. Successful sizes need one probe. A nonresponding size requires three attempts before the bound is lowered. At the configured ceilings of 1,452 and 9,000 bytes, the eight-byte search has at most 5 and 10 midpoint sizes after the ceiling fails, respectively, plus base validation and the ceiling attempt.

| Simulated IPv6 path MTU | Confirmed UDP payload | Client probes before | Client probes after |
| ---: | ---: | ---: | ---: |
| 1,400 | 1,352 | 18 | 13 |
| 9,000 | 8,952 | 23 | 18 |
| Path at or above configured ceiling | Exact ceiling | 2 | 2 |

### After the handshake and probe fixes

Measured commit `60969fa39df144355a129fe0ba996fb3a3755dfa` with `quicbench -counter=auto -n 15` on 2026-11-18 UTC with Go 1.27.3 linux/amd64, Valgrind 3.24.0 and Linux 6.12.113+. The memory handshake boundary is confirmation as described above. The full local interop matrix returned 73 passes, four peer-unsupported cells, and seven project-unsupported HTTP/3 cells.

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3199644	3195973	-
memory	handshake	server	2698510	2697977	-
memory	download	client	4545125	4491923	4.335
memory	download	server	4451279	4407020	4.245
memory	download	total	8988657	8904434	8.572
loopback	handshake	client	3429145	3345897	-
loopback	handshake	server	2890282	2809003	-
loopback	download	client	5388321	5303597	5.139
loopback	download	server	5618540	5514606	5.358
loopback	download	total	10962721	10856620	10.455
loopback-jumbo	handshake	client	3388720	3335223	-
loopback-jumbo	handshake	server	2909415	2814923	-
loopback-jumbo	download	client	3894557	3790063	3.714
loopback-jumbo	download	server	4057634	3838594	3.870
loopback-jumbo	download	total	7965344	7682030	7.596
memory_ip_mtu=1500 memory_udp_ceiling=1452
path	side	max_handshake_datagram	max_download_datagram	final_plpmtu
memory	client	1200	1452	1452
memory	server	1452	1443	1452
loopback	client	1200	1452	1452
loopback	server	1200	1452	1452
loopback-jumbo	client	1200	9000	9000
loopback-jumbo	server	1200	9000	9000
```

## Earlier recorded run

Measured commit `1fb8bb6d894e01de02a39d34adbbba2947ad1d05` on 2026-11-18 UTC. Go 1.27.3 linux/amd64, Valgrind 3.24.0, and Linux 6.12.113+. The hardware PMU probe returned ENOENT and auto mode used Callgrind.

```sh
go run ./cmd/quicbench -counter=auto -n 15
```

```text
perf unavailable: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3255615	3247463	-
memory	handshake	server	2807006	2799304	-
memory	download	client	4476229	4452477	4.269
memory	download	server	4361793	4331211	4.160
memory	download	total	8849924	8814208	8.440
loopback	handshake	client	3467190	3393072	-
loopback	handshake	server	3027755	2957402	-
loopback	download	client	5315013	5245076	5.069
loopback	download	server	5533110	5425407	5.277
loopback	download	total	10867727	10670483	10.364
```

## Previous loopback baseline

Measured commit `a09ff07a6a09a03cde65f457689331eab1773810` on 2026-11-18 UTC. Go 1.27.3 linux/amd64, Valgrind 3.24.0, and Linux 6.12.113+. The VM's hardware PMU probe returned ENOENT and auto mode used Callgrind.

```sh
go run ./cmd/quicbench -counter=auto -n 15
```

```text
perf unavailable: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3247800	3240035	-
memory	handshake	server	2801730	2795378	-
memory	download	client	4502672	4457315	4.294
memory	download	server	4380031	4343501	4.177
memory	download	total	8884082	8819304	8.473
loopback	handshake	client	3442317	3377050	-
loopback	handshake	server	3025649	2938007	-
loopback	download	client	5254644	5209830	5.011
loopback	download	server	5513088	5433801	5.258
loopback	download	total	10770317	10677143	10.271
```

## Historical baseline

Measured commit `3c1b92e2829a40755f964511b30a06f5500824fd`. Go 1.27.3 linux/amd64, Valgrind 3.24.0, Linux 6.12.113+, Intel(R) Xeon(R) Processor as reported by `lscpu`.

```sh
dir=/tmp/quicbench-recorded-$(git rev-parse --short HEAD)
mkdir -p "$dir"
CGO_ENABLED=0 go build -o "$dir/quicbench" ./cmd/quicbench
"$dir/quicbench" -counter=auto -n 15 -profiles "$dir/profiles" | tee "$dir/benchmark.tsv"
```

```text
perf unavailable: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3240060	3234245	-
memory	handshake	server	2788749	2783361	-
memory	download	client	4424309	4411738	4.219
memory	download	server	4373348	4326532	4.171
memory	download	total	8815092	8746982	8.407
loopback	handshake	client	3431853	3372197	-
loopback	handshake	server	3022857	2973684	-
loopback	download	client	4873434	4840289	4.648
loopback	download	server	5437011	5364337	5.185
loopback	download	total	10339926	10213399	9.861
```

## TLS work in the handshake profiles

The first handshake sample from each role and path is broken down below. Each row groups exclusive `Ir` by source file from `callgrind_annotate`. Exclusive counts avoid counting time on another goroutine as part of the suspended function's call tree. The other crypto column includes standard-library crypto primitives used by TLS and by QUIC packet protection. Other includes the benchmark driver, UDP adapter, and remaining library sources.

| Path | Role | `crypto/tls` | Other crypto | `quic/` | Runtime | Other | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| memory | client | 13554 | 2689300 | 93341 | 367300 | 77226 | 3240721 |
| memory | server | 9284 | 2287583 | 148228 | 297270 | 46477 | 2788842 |
| loopback | client | 13554 | 2671825 | 92581 | 530387 | 82479 | 3390826 |
| loopback | server | 9284 | 2287404 | 151910 | 551374 | 55992 | 3055964 |

For example, the memory handshake profiles attribute 36,404 self instructions per role to `crypto/ecdh.x25519ScalarMult` in `x25519.go`, plus instructions in its called and inlined field operations. The client profile includes `readServerCertificate`, `crypto/x509.(*Certificate).Verify`, and Ed25519 verification. The server profile includes `sendServerCertificate` and Ed25519 signing. Use a built executable for symbolized profiles.

```sh
callgrind_annotate --inclusive=no --show-percs=no --threshold=100 --auto=no \
  "$dir/profiles/memory-1-client.1"
callgrind_annotate --inclusive=no --show-percs=no --threshold=100 --auto=no \
  "$dir/profiles/memory-1-server.1"
```

## Historical 10 MiB loopback transfer with m-quic vs quic-go

Each sample downloads **10 MiB (10 × 1024 × 1024 = 10,485,760 bytes)** over one bidirectional QUIC v1 stream with ALPN `hq-interop` and the HTTP/0.9-style request `GET /file\r\n`. Separate client and server processes share the same KVM guest and use real IPv4 UDP sockets on `127.0.0.1`. The file is in tmpfs, and the client counts and discards the response. Each pair has 2 warm-ups, 15 fresh measured connections, and a separate diagnostic connection that checks the response byte count and SHA-256. Both endpoints use the same TLS fixture and the default Go curve preferences.

- **Native timing.** Wall time runs from before the client enters its transport driver, with its socket already bound, through delivery of the final response byte. It includes the handshake. The client transfer window starts at the first application request write, immediately after the handshake-confirmation callback for m-quic, and ends at that same final byte. Goodput divides the file size by each sample's wall time before calculating the median, minimum, and maximum. CPU time is each worker's user plus system time from `getrusage(RUSAGE_SELF)` just before printing the result. The allocator deltas run from before transport setup through endpoint teardown and include handshake and closing work.
- **Transport settings.** m-quic uses its Linux `udp/` path with GSO, GRO, and mmsg and a 1,452-byte PMTUD ceiling. This models a conservative 1,500-byte link budget on an IPv4 loopback run. A 1,500-byte IPv4 packet with ordinary headers can carry 1,472 bytes of UDP payload. Actual loopback MTU was 65,536. quic-go v0.65.0's `internal/protocol/protocol.go` sets `MaxPacketBufferSize` to 1,452 and `connection.go` applies it in `maxMTU()`. quic-go uses its default socket settings and GSO. m-quic explicitly raises its 8 MiB default per-stream send and receive buffer capacity to 10 MiB for this benchmark. Its HQ server reads the whole file before writing it to the stream. The quic-go server streams from the open file.
- **UDP payloads.** The diagnostic reports the mode and maximum datagram payload per endpoint. It uses m-quic's send observer at the socket boundary and quic-go's successful socket writes, splitting GSO writes at the `UDP_SEGMENT` size. The GSO column counts quic-go datagrams sent through such writes. The kernel socket buffer limits below were left in place. In the smoke run quic-go reported a requested 7,168 KiB receive buffer and an effective 416 KiB. The final script suppresses the repeated warning logs.
- **Callgrind.** Each row comes from one 10 MiB transfer with that endpoint profiled and the peer running natively. Whole-process Ir is the sum of the setup, transfer-window, and final Callgrind dumps and covers Go runtime startup through exit. The client window uses the same application boundaries as the native transfer time. The server window starts just before reading the file and includes completion handling. m-quic drives its one-shot close/drain loop to return, and quic-go waits for the client's clean close. Ir/B divides by 10,485,760. Callgrind serializes threads and slows endpoints, so only Ir is reported from those runs. After a Callgrind signal-handling assertion with the default Go scheduler settings, the successful run used one Go scheduler processor and disabled asynchronous preemption for the profiled worker. The hardware PMU probe returned `ENOENT`.
- **Contention.** Background processes were active and the endpoints shared all eight available vCPUs. The native runs saw 1-minute load averages of 2.87 to 3.44, and the highest recorded value during profiling was 3.86. The VM was shared and the workers used default CPU affinity.

### Recorded run

Command from the repository root

```sh
bench/transfer10m.sh > /tmp/quicbench10-final.log 2>&1
```

Exact output

```text
date: 2026-11-18T08:52:52-08:00
commit: 3b8c6611067cc7cfb457c126a45505d1d6217997
Go: go version go1.27.3 linux/amd64
quic-go: github.com/quic-go/quic-go v0.65.0
kernel: Linux 6.12.113+
nproc: 8
Valgrind: valgrind-3.24.0
Model name:                              Intel(R) Xeon(R) Processor
Hypervisor vendor:                       KVM
loopback MTU: 65536
CGO_ENABLED=0 GOMAXPROCS=(default) GODEBUG=(default)
hardware PMU probe: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory
net.core.rmem_default=212992
net.core.rmem_max=212992
net.core.wmem_default=212992
net.core.wmem_max=212992
payload_bytes=10485760 replicas=15 warmups=2 fixture_fs=tmpfs sha256=aecf3c2ab8aca74852bca07b54136cecb3fdafdc35540068ed952c0b89538e0d
m-quic->m-quic native start: 08:52:52 up  2:24,  0 users,  load average: 2.87, 2.88, 2.81
m-quic->m-quic native end: 08:52:53 up  2:24,  0 users,  load average: 2.87, 2.88, 2.81
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 08:52:53 up  2:24,  0 users,  load average: 2.87, 2.88, 2.81
quic-go->quic-go native end: 08:52:54 up  2:24,  0 users,  load average: 2.87, 2.88, 2.81
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 08:52:54 up  2:24,  0 users,  load average: 2.87, 2.88, 2.81
m-quic->quic-go native end: 08:52:56 up  2:24,  0 users,  load average: 3.44, 2.99, 2.85
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 08:52:56 up  2:24,  0 users,  load average: 3.44, 2.99, 2.85
quic-go->m-quic native end: 08:52:58 up  2:24,  0 users,  load average: 3.44, 2.99, 2.85
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 08:52:58 up  2:24,  0 users,  load average: 3.44, 2.99, 2.85
m-quic->m-quic Callgrind client end: 08:53:00 up  2:24,  0 users,  load average: 3.56, 3.03, 2.86
m-quic->m-quic Callgrind server start: 08:53:00 up  2:24,  0 users,  load average: 3.56, 3.03, 2.86
m-quic->m-quic Callgrind server end: 08:53:03 up  2:24,  0 users,  load average: 3.56, 3.03, 2.86
quic-go->quic-go Callgrind client start: 08:53:03 up  2:24,  0 users,  load average: 3.56, 3.03, 2.86
quic-go->quic-go Callgrind client end: 08:53:05 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
quic-go->quic-go Callgrind server start: 08:53:05 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
quic-go->quic-go Callgrind server end: 08:53:07 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
m-quic->quic-go Callgrind client start: 08:53:07 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
m-quic->quic-go Callgrind client end: 08:53:09 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
m-quic->quic-go Callgrind server start: 08:53:09 up  2:24,  0 users,  load average: 3.76, 3.08, 2.88
m-quic->quic-go Callgrind server end: 08:53:12 up  2:24,  0 users,  load average: 3.86, 3.11, 2.89
quic-go->m-quic Callgrind client start: 08:53:12 up  2:24,  0 users,  load average: 3.86, 3.11, 2.89
quic-go->m-quic Callgrind client end: 08:53:14 up  2:24,  0 users,  load average: 3.86, 3.11, 2.89
quic-go->m-quic Callgrind server start: 08:53:14 up  2:24,  0 users,  load average: 3.86, 3.11, 2.89
quic-go->m-quic Callgrind server end: 08:53:16 up  2:24,  0 users,  load average: 3.79, 3.11, 2.89

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	25.023	21.503	31.577	23.324	20.070	29.648	399.631	316.689	465.060	3352.346	2656.576	3901.209
quic-go->quic-go	21.172	17.373	47.387	19.736	15.687	45.864	472.314	211.029	575.605	3962.060	1770.241	4828.525
m-quic->quic-go	17.403	15.392	22.477	15.638	13.515	20.715	574.610	444.899	649.691	4820.175	3732.087	5450.004
quic-go->m-quic	29.509	25.276	42.487	27.806	23.492	39.927	338.875	235.363	395.627	2842.687	1974.371	3318.759

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    25.023          21.503       31.577       23.324              20.070           29.648           399.631       316.689    465.060    3352.346       2656.576    3901.209
quic-go->quic-go  21.172          17.373       47.387       19.736              15.687           45.864           472.314       211.029    575.605    3962.060       1770.241    4828.525
m-quic->quic-go   17.403          15.392       22.477       15.638              13.515           20.715           574.610       444.899    649.691    4820.175       3732.087    5450.004
quic-go->m-quic   29.509          25.276       42.487       27.806              23.492           39.927           338.875       235.363    395.627    2842.687       1974.371    3318.759

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	16.200	1893.0	24382832.0
m-quic->m-quic	server	27.851	3133.0	34924544.0
quic-go->quic-go	client	30.426	28094.0	2560000.0
quic-go->quic-go	server	28.387	14303.0	2048456.0
m-quic->quic-go	client	16.999	2515.0	24409784.0
m-quic->quic-go	server	26.334	13055.0	1623216.0
quic-go->m-quic	client	33.646	27618.0	3282176.0
quic-go->m-quic	server	30.811	2672.0	34918672.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  16.200  1893.0   24382832.0
m-quic->m-quic    server  27.851  3133.0   34924544.0
quic-go->quic-go  client  30.426  28094.0  2560000.0
quic-go->quic-go  server  28.387  14303.0  2048456.0
m-quic->quic-go   client  16.999  2515.0   24409784.0
m-quic->quic-go   server  26.334  13055.0  1623216.0
quic-go->m-quic   client  33.646  27618.0  3282176.0
quic-go->m-quic   server  30.811  2672.0   34918672.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	57	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	293
quic-go->quic-go	server	1435	1435	8451
m-quic->quic-go	client	54	1452	-
m-quic->quic-go	server	1435	1441	7892
quic-go->m-quic	client	38	1441	242
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  57              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           293
quic-go->quic-go  server  1435            1435           8451
m-quic->quic-go   client  54              1452           -
m-quic->quic-go   server  1435            1441           7892
quic-go->m-quic   client  38              1441           242
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	74225907	7.079	47227831	4.504
m-quic->m-quic	server	82390849	7.857	55205968	5.265
quic-go->quic-go	client	112387069	10.718	86661710	8.265
quic-go->quic-go	server	112451440	10.724	87567288	8.351
m-quic->quic-go	client	76005151	7.248	49013117	4.674
m-quic->quic-go	server	111995065	10.681	87147234	8.311
quic-go->m-quic	client	109195920	10.414	83443191	7.958
quic-go->m-quic	server	84021723	8.013	56942901	5.430

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  74225907   7.079       47227831   4.504
m-quic->m-quic    server  82390849   7.857       55205968   5.265
quic-go->quic-go  client  112387069  10.718      86661710   8.265
quic-go->quic-go  server  112451440  10.724      87567288   8.351
m-quic->quic-go   client  76005151   7.248       49013117   4.674
m-quic->quic-go   server  111995065  10.681      87147234   8.311
quic-go->m-quic   client  109195920  10.414      83443191   7.958
quic-go->m-quic   server  84021723   8.013       56942901   5.430
```

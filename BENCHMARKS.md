# QUIC instruction baseline

The harness reports the median and minimum for each role and phase. Download totals sum the sides within each iteration before calculating the statistics. Download instructions per byte divide the median by 1,048,576. The elapsed-time backend reports nanoseconds with no per-byte instruction column value.

## Measurement boundaries

- **Memory** records a complete two-sided handshake and hq-format 1 MiB transfer using simulated time. Each measured worker replays only one side from that transcript, using the original timestamps and batches. Both role replays check every outbound datagram for byte equality, including handshake ciphertext, and the client checks all 1 MiB of plaintext. The timer, receive, send, and stream calls run inside the window along with the small replay driver. The fixture, transcript decoding, per-phase output buffers, and replay comparisons sit outside the window. The download opens a fresh stream on the established connection and includes first-use stream buffer allocation.
- **Loopback** runs isolated client and server workers on real IPv4 loopback UDP sockets. Socket creation and fixture generation precede measurement. The server uses the production endpoint loop in one-connection mode. The handshake window includes connection construction, endpoint and adapter setup, and all TLS operations. The client switches phases at HANDSHAKE_DONE and the server switches after sending confirmation. The windows include userspace UDP batching, deadline handling and hq work. The client flushes its final ACK and drives the closing period. The single-transfer server drives closing or draining after the final response is acknowledged. Kernel-side syscall and network processing execute outside the counted guest userspace.
- Both paths use TLS 1.3 with X25519, an Ed25519 certificate, and a fixed certificate verification time. The memory fixture supplies seeded randomness with a separate response to Go's optional one-byte RNG probe. Go 1.27 requires `GODEBUG=cryptocustomrand=1` to use that reader for X25519. The default hybrid exchange uses process-global randomness, so the harness explicitly selects X25519. Workers use one Go scheduler processor with automatic GC and asynchronous preemption disabled to reduce runtime variation and avoid Callgrind's signal handling failure. The fixture is for measurement only.

## Counters
Valgrind Callgrind Ir (executed user-space instructions) is the official instruction metric for this project. The perf_event backend is retained for bare-metal comparison only.

- `-counter=auto` uses Callgrind on amd64 when Valgrind is on PATH and otherwise uses elapsed time. The pre-DPLPMTUD harness tried the hardware event first. Select a backend directly with `-counter=perf|callgrind|time`. Explicit counter errors fail the run.
- **Callgrind** runs a worker with instrumentation initially disabled. The amd64 Valgrind client-request ABI starts instrumentation, dumps the process-wide `Ir` events and resets counters at each phase boundary, then stops instrumentation. The workers collect all threads, including the standard library's TLS handshake goroutine. Callgrind reports executed guest userspace instructions. Runtime and socket scheduling can change the work performed between samples.
- **Perf** opens a pinned `PERF_TYPE_HARDWARE / PERF_COUNT_HW_INSTRUCTIONS` event on the stopped single-threaded worker launcher before exec. Worker threads inherit it, including threads scheduled for TLS. The parent gates it over the two windows at pipe handshakes, and kernel and hypervisor work is excluded. This includes a small amount of userspace synchronization at both boundaries. The VM has no hardware PMU, so the inherited hardware path could not be exercised here.
- **Time** measures each worker's elapsed window and includes socket waits. The sum of client and server times can exceed the transfer's wall-clock time.

## DPLPMTUD benchmark comparison

Both runs used `quicbench -counter=auto -n 15` on 2026-11-18 UTC with Go 1.27.3 linux/amd64, Valgrind 3.24.0 and Linux 6.12.113+. The loopback interface MTU was 65,536 bytes. The after harness models a 1,500-byte IPv6 path in memory, corresponding to a 1,452-byte UDP payload ceiling. Loopback uses the discovered payload size with local caps of 1,452 and 9,000 bytes. The packet-size columns report the largest outgoing UDP datagram per role and phase, and the final PLPMTU. A range spans the observed per-run maxima. Loopback packet-size observation runs inside the counted windows. Memory settles discovery before switching to the download phase. The loopback phase boundary remains handshake confirmation, so discovery can continue during the download.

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

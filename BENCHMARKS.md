# QUIC instruction baseline

The harness reports the median and minimum for each role and phase. Download totals sum the sides within each iteration before calculating the statistics. Download instructions per byte divide the median by 1,048,576. The elapsed-time backend reports nanoseconds with no per-byte instruction column value.


## Bounded stream windows

Measured on November 18, 2026 at `290c403fb6c34e2263698fc6ad25561a4b4d8d2c`. The transport and HQ endpoints used their default 1 MiB stream rings. The 10 MiB workload kept the existing 1,452-byte UDP payload cap. The targeted Docker interoperability runner was active on the host during measurement.

### `go run ./cmd/quicbench -counter=auto -n 15`

```text
counter=callgrind iterations=15 unit=instructions download_bytes=1048576
path	scenario	side	median	min	median_instructions_per_byte
memory	handshake	client	3201308	3196216	-
memory	handshake	server	2699301	2692847	-
memory	download	client	4482551	4427206	4.275
memory	download	server	4349760	4347908	4.148
memory	download	total	8850015	8777089	8.440
loopback	handshake	client	3393307	3347264	-
loopback	handshake	server	3001875	2933651	-
loopback	download	client	5400613	5344664	5.150
loopback	download	server	5548317	5389367	5.291
loopback	download	total	10924749	10738005	10.419
loopback-jumbo	handshake	client	3403489	3337495	-
loopback-jumbo	handshake	server	3025259	2932042	-
loopback-jumbo	download	client	3828153	3750175	3.651
loopback-jumbo	download	server	4154396	3670948	3.962
loopback-jumbo	download	total	8010248	7499101	7.639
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
date: 2026-11-18T09:19:00-08:00
commit: 290c403fb6c34e2263698fc6ad25561a4b4d8d2c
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
m-quic->m-quic native start: 09:19:00 up  2:50,  0 users,  load average: 4.27, 3.53, 3.33
m-quic->m-quic native end: 09:19:00 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
m-quic->m-quic SHA-256 verified
quic-go->quic-go native start: 09:19:00 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
quic-go->quic-go native end: 09:19:01 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
quic-go->quic-go SHA-256 verified
m-quic->quic-go native start: 09:19:01 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
m-quic->quic-go native end: 09:19:03 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
m-quic->quic-go SHA-256 verified
quic-go->m-quic native start: 09:19:03 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
quic-go->m-quic native end: 09:19:05 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
quic-go->m-quic SHA-256 verified
Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1
m-quic->m-quic Callgrind client start: 09:19:05 up  2:50,  0 users,  load average: 4.09, 3.51, 3.33
m-quic->m-quic Callgrind client end: 09:19:06 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
m-quic->m-quic Callgrind server start: 09:19:06 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
m-quic->m-quic Callgrind server end: 09:19:08 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
quic-go->quic-go Callgrind client start: 09:19:08 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
quic-go->quic-go Callgrind client end: 09:19:10 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
quic-go->quic-go Callgrind server start: 09:19:10 up  2:50,  0 users,  load average: 4.08, 3.52, 3.33
quic-go->quic-go Callgrind server end: 09:19:12 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
m-quic->quic-go Callgrind client start: 09:19:12 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
m-quic->quic-go Callgrind client end: 09:19:13 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
m-quic->quic-go Callgrind server start: 09:19:13 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
m-quic->quic-go Callgrind server end: 09:19:15 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
quic-go->m-quic Callgrind client start: 09:19:15 up  2:50,  0 users,  load average: 4.39, 3.59, 3.35
quic-go->m-quic Callgrind client end: 09:19:17 up  2:50,  0 users,  load average: 4.52, 3.63, 3.37
quic-go->m-quic Callgrind server start: 09:19:17 up  2:50,  0 users,  load average: 4.52, 3.63, 3.37
quic-go->m-quic Callgrind server end: 09:19:18 up  2:50,  0 users,  load average: 4.52, 3.63, 3.37

Native timings and wall goodput (TSV)
pair	wall_ms_median	wall_ms_min	wall_ms_max	transfer_ms_median	transfer_ms_min	transfer_ms_max	MiB/s_median	MiB/s_min	MiB/s_max	Mbit/s_median	Mbit/s_min	Mbit/s_max
m-quic->m-quic	15.229	12.844	26.152	13.366	11.390	24.453	656.653	382.380	778.567	5508.408	3207.640	6531.090
quic-go->quic-go	21.260	17.524	46.230	19.563	16.014	44.721	470.362	216.308	570.652	3945.681	1814.519	4786.976
m-quic->quic-go	19.102	16.298	28.023	16.912	14.666	25.390	523.507	356.844	613.586	4391.496	2993.423	5147.131
quic-go->m-quic	18.272	16.208	31.884	16.747	14.671	30.261	547.296	313.640	616.966	4591.048	2631.004	5175.486

Native timings and wall goodput (human)
pair              wall_ms_median  wall_ms_min  wall_ms_max  transfer_ms_median  transfer_ms_min  transfer_ms_max  MiB/s_median  MiB/s_min  MiB/s_max  Mbit/s_median  Mbit/s_min  Mbit/s_max
m-quic->m-quic    15.229          12.844       26.152       13.366              11.390           24.453           656.653       382.380    778.567    5508.408       3207.640    6531.090
quic-go->quic-go  21.260          17.524       46.230       19.563              16.014           44.721           470.362       216.308    570.652    3945.681       1814.519    4786.976
m-quic->quic-go   19.102          16.298       28.023       16.912              14.666           25.390           523.507       356.844    613.586    4391.496       2993.423    5147.131
quic-go->m-quic   18.272          16.208       31.884       16.747              14.671           30.261           547.296       313.640    616.966    4591.048       2631.004    5175.486

Native resource medians (TSV)
pair	side	cpu_ms	mallocs	allocated_bytes
m-quic->m-quic	client	15.070	2322.0	5521192.0
m-quic->m-quic	server	18.522	2405.0	5562800.0
quic-go->quic-go	client	32.055	27265.0	2111560.0
quic-go->quic-go	server	30.612	13783.0	1959096.0
m-quic->quic-go	client	16.188	2726.0	5542192.0
m-quic->quic-go	server	31.451	12980.0	1466328.0
quic-go->m-quic	client	31.514	25721.0	1584144.0
quic-go->m-quic	server	21.081	2381.0	5568344.0

Native resource medians (human)
pair              side    cpu_ms  mallocs  allocated_bytes
m-quic->m-quic    client  15.070  2322.0   5521192.0
m-quic->m-quic    server  18.522  2405.0   5562800.0
quic-go->quic-go  client  32.055  27265.0  2111560.0
quic-go->quic-go  server  30.612  13783.0  1959096.0
m-quic->quic-go   client  16.188  2726.0   5542192.0
m-quic->quic-go   server  31.451  12980.0  1466328.0
quic-go->m-quic   client  31.514  25721.0  1584144.0
quic-go->m-quic   server  21.081  2381.0   5568344.0

UDP diagnostic (TSV)
pair	side	mode_payload_B	max_payload_B	quic_go_gso_datagrams
m-quic->m-quic	client	40	1452	-
m-quic->m-quic	server	1441	1452	-
quic-go->quic-go	client	34	1441	264
quic-go->quic-go	server	1441	1441	7833
m-quic->quic-go	client	32	1452	-
m-quic->quic-go	server	1441	1441	7992
quic-go->m-quic	client	38	1441	236
quic-go->m-quic	server	1441	1452	-

UDP diagnostic (human)
pair              side    mode_payload_B  max_payload_B  quic_go_gso_datagrams
m-quic->m-quic    client  40              1452           -
m-quic->m-quic    server  1441            1452           -
quic-go->quic-go  client  34              1441           264
quic-go->quic-go  server  1441            1441           7833
m-quic->quic-go   client  32              1452           -
m-quic->quic-go   server  1441            1441           7992
quic-go->m-quic   client  38              1441           236
quic-go->m-quic   server  1441            1452           -

Callgrind (TSV)
pair	side	whole_Ir	whole_Ir/B	window_Ir	window_Ir/B
m-quic->m-quic	client	73408215	7.001	46497673	4.434
m-quic->m-quic	server	83435627	7.957	57634847	5.496
quic-go->quic-go	client	114430682	10.913	88724051	8.461
quic-go->quic-go	server	112296942	10.709	87491844	8.344
m-quic->quic-go	client	74781471	7.132	47945443	4.572
m-quic->quic-go	server	112758176	10.753	87816508	8.375
quic-go->m-quic	client	109246245	10.419	83507645	7.964
quic-go->m-quic	server	82131050	7.833	56465563	5.385

Callgrind (human)
pair              side    whole_Ir   whole_Ir/B  window_Ir  window_Ir/B
m-quic->m-quic    client  73408215   7.001       46497673   4.434
m-quic->m-quic    server  83435627   7.957       57634847   5.496
quic-go->quic-go  client  114430682  10.913      88724051   8.461
quic-go->quic-go  server  112296942  10.709      87491844   8.344
m-quic->quic-go   client  74781471   7.132       47945443   4.572
m-quic->quic-go   server  112758176  10.753      87816508   8.375
quic-go->m-quic   client  109246245  10.419      83507645   7.964
quic-go->m-quic   server  82131050   7.833       56465563   5.385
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

## DPLPMTUD benchmark comparison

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

## 10 MiB loopback transfer: m-quic vs quic-go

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

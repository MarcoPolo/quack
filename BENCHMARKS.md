# QUIC instruction baseline

The harness reports the median and minimum for each role and phase. Download totals sum the sides within each iteration before calculating the statistics. Download instructions per byte divide the median by 1,048,576. The elapsed-time backend reports nanoseconds with no per-byte instruction column value.


## Runner goodput, delayed ACKs, and pacing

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

## Bounded stream windows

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

# Benchmark baseline

Run from the repository root.

```sh
go run ./cmd/quicbench -n 15
```

Every iteration establishes a new connection, then transfers the deterministic 1 MiB response over that established connection. The harness checks the response bytes. It reports the median and minimum for each side and for the sum of both sides during download.

- **Memory / core calls** wires both cores together in the same process and uses a simulated monotonic clock. The sample includes construction and the send, receive, and recovery driver calls. The handshake phase drains the confirmation exchange before starting the hq request.
- **Loopback / core calls** sends real UDP datagrams while instrumenting construction, packet, and timer calls on each side. The client switches phases when it receives HANDSHAKE_DONE and before it submits the request. The server switches phases after sending its confirmation.
- **Loopback / full socket path** repeats the loopback transfer while measuring the socket driver, time handling, and hq application work in addition to the core. Socket creation and fixture generation happen outside this interval. Elapsed values include socket waits, so the sum of the two sides can exceed transfer wall time.

The Linux backend opens a pinned `PERF_TYPE_HARDWARE / PERF_COUNT_HW_INSTRUCTIONS` event with PID 0 and CPU -1. Each measured goroutine locks its OS thread before opening the counter. Kernel and hypervisor instructions are excluded. The standard library's internal TLS handshake goroutine runs independently of the measured thread, so its instructions are outside the sample. Measurement boundaries incur a small amount of userspace instrumentation overhead.

If a counter fails to open or run, the harness prints the error and reports elapsed nanoseconds for all measurements. Core-only elapsed values sum the time inside measured calls, including time spent waiting for the TLS driver during handshake.

## Recorded run

Go 1.27.3, Linux 6.12.113+ on x86-64 with `perf_event_paranoid=2`. The host returned ENOENT when asked to open the hardware instructions event.

```text
Instruction counting unavailable: perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): no such file or directory. Reporting ns/op instead.
Iterations per path: 15
memory / core calls
 handshake
  client            median=503910 min=430246 ns/op
  server            median=446335 min=341558 ns/op
 download 1 MiB
  client            median=698068 min=413589 ns/op
  server            median=995572 min=810837 ns/op
  total             median=1768904 min=1378967 ns/op
loopback / core calls
 handshake
  client            median=558873 min=453954 ns/op
  server            median=483475 min=375597 ns/op
 download 1 MiB
  client            median=400338 min=330799 ns/op
  server            median=3495063 min=1071815 ns/op
  total             median=3882409 min=1418807 ns/op
loopback / full socket path
 handshake
  client            median=1617469 min=1291668 ns/op
  server            median=1593706 min=1259297 ns/op
 download 1 MiB
  client            median=5407816 min=3296214 ns/op
  server            median=5430547 min=3329451 ns/op
  total             median=10838363 min=6625665 ns/op
```

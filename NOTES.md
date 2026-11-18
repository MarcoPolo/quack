# Progress

- Added loopback coverage for both roles against quicly, Quinn, and quic-go, with byte-for-byte downloads and protocol checks for Retry, resumption, 0-RTT, key update and close. The relay can delay server datagrams and drop 2% of short-header datagrams. See [INTEROP.md](INTEROP.md) for reproducible inputs and recorded results.
- Retry authenticates the original DCID, current CIDs, source address and token lifetime before admitting a connection. Resumption uses the Go TLS session events and a shared server ticket key. 0-RTT is opt-in for replay-safe requests and replays rejected bytes under 1-RTT protection. The client can initiate a key update and confirm the new phase.
- Normal HQ clients flush their final ACK, send application close code zero and drive the closing period. A one-transfer server can initiate a clean close after its final response is acknowledged. Regression tests cover repeat-close rate limiting, simultaneous close, draining silence, and idle expiry.
- Retained the existing zero-allocation checks for all three cipher suites and established direct and routed traffic. The Callgrind baseline and hardware PMU ENOENT are in [BENCHMARKS.md](BENCHMARKS.md).
- Added QUIC v2 packet protection and compatible v1-to-v2 negotiation, with RFC 9369 vectors and direct-v2 quic-go fixture coverage. The loopback runner now requires per-endpoint protocol evidence and stream counts.
- Docker and ns-3 runner verification remains outstanding. ECN, rebinding, migration and stateless reset remain future work. HTTP/3 is outside the HQ project scope.

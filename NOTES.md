# Progress

- Callgrind now counts each role in an isolated process, including the TLS handshake goroutine. In-memory replay verifies every outbound datagram against the recorded exchange. The hardware backend uses an inherited event opened before worker exec. The VM returns ENOENT for the hardware event. See [BENCHMARKS.md](BENCHMARKS.md) for the measured run.
- Configurable UDP payloads default to 1,452 bytes and honor the peer limit. Initial padding remains at least 1,200 bytes where required. DPLPMTUD is deferred.
- The server endpoint routes established CIDs by slot, handles Initial aliases and Version Negotiation, and drives concurrent peers on a shared socket. Connection close, draining, and idle expiry are implemented. The source address remains pinned during a connection.
- Eight active bidirectional stream slots recycle and retain their lazily allocated buffers. MAX_STREAMS replenishes when streams retire, and STREAMS_BLOCKED is sent at the peer limit. Local UDP tests passed with 2,000 requests on one connection and a second concurrent client.
- The cipher-suite recovery allocation tests and the established direct and routed allocation tests report zero allocations. Verified both quic-go roles over real UDP.
- The dispatch script accepts `handshake`, `transfer`, and `multiplexing`. Docker and the interop runner are unavailable on this VM. Retry, stateless reset, session tickets/0-RTT, path validation, and cross-implementation runner coverage are next.

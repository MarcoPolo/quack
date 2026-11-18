# Progress

- QUIC v1 wire encoding, Initial key derivation, three packet-protection suites, and peer-initiated 1-RTT key updates.
- Caller-driven TLS event processing, bounded stream reassembly, ACK processing, loss detection, PTO and CUBIC window growth.
- Linux UDP batching and offloads with fallback. Both directions of the 1 MiB loopback transfer against quic-go passed.
- Go's TLS QUIC API starts a handshake goroutine internally. The transport has no independent worker or timer.
- Next: in-memory transfer and allocation checks, CLI, measurements, and final verification.
- Existing untracked research files in the workspace are kept outside the project commits.

# Progress

- Implemented QUIC v1 wire encoding, TLS event driving, three packet-protection suites, peer-initiated key updates, bounded streams with receive-credit updates, ACKs, loss/PTO, and CUBIC.
- Verified in-memory transfer with and without loss, both quic-go roles over UDP, and the CLI with one and multiple files. Verified Linux mmsg, GSO/GRO, and plain UDP.
- Added RFC vectors, zero-allocation tests, the per-thread benchmark, and simulator endpoint dispatch.
- Go 1.27.3 starts a TLS handshake goroutine inside the mandated QUIC TLS API. QUIC transport scheduling stays with the caller.
- The local PMU open fails with ENOENT. The benchmark reports nanoseconds. Docker and interop-runner were unavailable locally.
- Next interoperability work includes a multi-connection CID router, graceful wire close, Retry, locally initiated rekeying, larger and reusable stream storage, and runner verification.
- Existing untracked research files in the workspace are kept outside the project commits.

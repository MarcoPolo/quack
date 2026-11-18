# QUIC v1 transport design

## Packages

| Package | Responsibility |
| --- | --- |
| `quic` | Packet and frame encoding, packet protection, TLS event handling, streams, flow control, ACK tracking, recovery, and congestion control |
| `hq` | HTTP/0.9 requests and filesystem responses over bidirectional streams, using ALPN `hq-interop` |
| `udp` | Connection driving, monotonic time, deadlines, UDP batching, and peer-address filtering |
| `cmd/quicclient`, `cmd/quicserver` | File transfer commands and TLS configuration |
| `internal/sim`, `internal/testutil` | In-memory driver and deterministic test inputs |
| `internal/perfcount`, `cmd/quicbench` | Per-thread PMU and elapsed-time measurement |

Transport details follow QUIC v1, QUIC TLS, QUIC recovery, and CUBIC. [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) · [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) · [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html) · [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html)

## Sans-I/O API

Each connection has one owner. The owner serializes protocol and stream calls, receives and routes datagrams, and drives transmission and deadlines. Using explicit batches lets the owner share an event loop among multiple connections. The pull model is inspired by quicly. [h2o/quicly](https://github.com/h2o/quicly)

```go
type Time int64 // monotonic nanoseconds in a caller-selected epoch
const Never Time = 1<<63 - 1
const DatagramSize = 1200
type Datagram struct { Data []byte }

type Config struct {
    TLS *tls.Config
    Random io.Reader
    WallTime time.Time
    InitialMaxData, InitialMaxStreamData uint64
}

func NewClient(cfg Config) (*Conn, error)
func NewServer(cfg Config, initial []byte) (*Conn, error)
func (c *Conn) LocalID() []byte
func (c *Conn) Receive(now Time, batch []Datagram) error
func (c *Conn) Send(now Time, out []Datagram) int
func (c *Conn) NextTimeout() Time
func (c *Conn) HandleTimeout(now Time)
func (c *Conn) Close() error

func (c *Conn) Ready() bool
func (c *Conn) Confirmed() bool
func (c *Conn) Pending() bool
func (c *Conn) Err() error
func (c *Conn) OpenStream() (uint64, error)
func (c *Conn) StreamOpen(id uint64) bool
func (c *Conn) Write(id uint64, p []byte, fin bool) (int, error)
func (c *Conn) Read(id uint64, p []byte) (n int, fin bool)
```

- `NewServer` extracts and copies the client's Initial connection IDs. Feed that Initial to `Receive` after construction. Treat the `LocalID` view as read-only.
- `Receive` reads complete UDP payloads and walks coalesced long-header packets. It decrypts in connection-owned scratch. Callers can reuse every receive slot on return.
- Give each `Send` slot separate backing storage with at least `DatagramSize` capacity. The first returned slots contain complete UDP payloads. The caller can reuse a slot once it has consumed or transmitted its payload. The transport records each generated packet at `now`, so a later socket drop is recovered as packet loss.
- `Write` copies the entire input into bounded stream storage and can commit the final offset. `Read` copies contiguous bytes into caller storage, advances the read offset, and exposes FIN once all preceding bytes have been consumed. Poll `StreamOpen` for server-side stream discovery.
- `Ready` means TLS produced application keys and completed. `Confirmed` means the server finished the handshake or the client received HANDSHAKE_DONE. `Pending` reports queued or outstanding send work. `Close` releases the TLS driver. Wire-level close and draining remain future work.

The owner supplies nondecreasing timestamps from one nonnegative monotonic epoch. After receiving data, writing a stream, or reaching a deadline, call `Send` until the batch is short or empty. `NextTimeout` returns the earliest loss, PTO, or idle deadline, or `Never`. At expiry call `HandleTimeout`, then drain `Send`. The transport has no socket, clock read, Go timer, or independently scheduled transport worker.

## TLS and packet protection

`tls.QUICClient` and `tls.QUICServer` consume ordered CRYPTO bytes and emit secrets, transport parameters, and handshake output through `NextEvent`. The caller supplies randomness and certificate verification wall time, either through `TLS.Time` or the `WallTime` snapshot. Caller-supplied TLS callbacks execute under the TLS driver. Use in-memory callbacks and randomness if the embedding requires every call to avoid I/O.

Go 1.27.3 implements `tls.QUICConn.Start` with an internal handshake goroutine. Transport work stays on the calling thread, while the TLS driver synchronizes with its own goroutine during handshake. This is a limitation of the required standard-library API for a literal no-goroutine handshake.

Initial AES-128 keys derive from the destination connection ID. TLS installs AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305 objects for Handshake and 1-RTT. Packet nonces, header masks, and decrypt scratch are reused. Peer key updates use prepared next keys and preserve the header protection key. Key installation and deriving the next epoch can allocate. Normal 1-RTT packet processing reuses the installed objects.

## Batching, streams, and recovery

Each packet number space has a sorted interval array for receive ACK ranges, a dense active sent-packet array, a bounded packet history ring, and a retransmission descriptor array. A descriptor points by stream or CRYPTO offset into owned byte storage. Recovery rebuilds frames in new packets. Congestion and packet metadata use values in contiguous storage.

A connection supports eight client-initiated bidirectional streams with up to 8 MiB in each direction per stream. A stream allocates its byte buffers when opened. It keeps data at absolute offsets for the connection lifetime, so sparse arrivals and retransmissions use the same indexing. Payload scheduling rotates among writable streams. The receiver can advertise smaller initial windows, then replenishes connection and stream credit based on bytes consumed. The transport enforces limits against highest received offsets and uses MAX_DATA and MAX_STREAM_DATA for credit updates.

Recovery applies packet and time thresholds, RTT estimation and ACK delay, exponential PTO with probes, anti-amplification, and bounded per-space persistent congestion detection. CUBIC tracks slow start, multiplicative decrease, the cubic target, and the Reno-friendly estimate. ACKs are generated when the caller drains a received batch, and datagrams are capped at 1200 bytes on send. Pacing, adaptive reordering thresholds, and broader recovery conformance testing remain open.

On Linux the adapter batches by peer with `sendmmsg` and `recvmmsg`, groups equal-size outgoing datagrams with UDP GSO, and splits incoming UDP GRO buffers into individual datagrams. An ordinary UDP path is available when batching or offloads are unavailable. The current server adapter handles one peer at a time. A multi-connection adapter can route by destination CID, including an alias for the original Initial DCID during handshake, and select a destination path separately from the core.

## Tests and measurement

- RFC vectors cover variable integers, Initial secrets and the full protected Initial packet, and the ChaCha20 packet, header mask, and key update secret.
- The in-memory test verifies a 1 MiB hq response byte-for-byte with normal delivery and with deterministic Initial and stream loss.
- Loopback tests run our client against quic-go's server and quic-go's client against our server. Linux tests exercise both batching primitives, GSO/GRO, and plain UDP.
- `testing.AllocsPerRun` exercises writes, protected sends, receives, ACKs, congestion response, retransmission, and reads on opened streams. There is one fixture per cipher suite and any nonzero result fails the test.
- `quicbench` measures each side's timed core calls in memory and over loopback. A separate loopback run measures the full adapter path on each side's thread. Handshake and established transfer are distinct phases. See [BENCHMARKS.md](BENCHMARKS.md) for timing boundaries and the recorded run.

## Extension points

Version-specific packet types, salts, and labels can sit behind a version record. Retry and version negotiation belong at Initial routing and key setup. A connection-ID registry and a per-path record would enable CID rotation, NAT rebinding, validation, and ECN without coupling sockets to the transport core. TLS session events can install early-data keys alongside the application packet number space when the application has a replay policy. Stream retirement, replenishing MAX_STREAMS, and reclaiming acknowledged storage are needed for long-lived connections.

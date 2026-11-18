# QUIC v1 transport design

## Packages

| Package | Responsibility |
| --- | --- |
| `quic` | Sans-I/O connections and server endpoint, packet protection, TLS events, streams, ACKs, recovery, and CUBIC |
| `hq` | HTTP/0.9 requests and filesystem responses over bidirectional streams with ALPN `hq-interop` |
| `udp` | Socket I/O, address conversion, batching, monotonic time, and deadlines |
| `cmd/quicclient`, `cmd/quicserver` | File transfer commands and TLS configuration |
| `internal/sim`, `internal/testutil` | In-memory test driver and reproducible fixtures |
| `cmd/quicbench`, `internal/perfcount` | Isolated instruction-count and elapsed-time measurement |

Transport, TLS integration, recovery, and CUBIC follow the respective protocol specifications. [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) · [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) · [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html) · [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html)

## Sans-I/O API

A single owner serializes operations on a connection and its endpoint. The owner supplies a monotonic timestamp, feeds complete datagrams, runs expired deadlines, and pulls a batch of datagrams to transmit. One event loop can own many connections. The pull interface is inspired by quicly. [quicly](https://github.com/h2o/quicly)

```go
type Time int64
const Never Time = 1<<63 - 1

const DatagramSize = 1452
const MaxDatagramSize = 9000
const MaxConcurrentStreams = 8

type Datagram struct{ Data []byte }
type AddressedDatagram struct {
    Datagram
    Addr netip.AddrPort
}
type Config struct {
    TLS *tls.Config
    MaxUDPPayloadSize int
    Random io.Reader
    WallTime time.Time
    InitialMaxData, InitialMaxStreamData uint64
}

type State uint8
const (
    Active State = iota
    Closing
    Draining
    Closed
)
type PeerClose struct {
    Code uint64
    Application bool
    Reason string
}
func (e *PeerClose) Error() string

func NewClient(cfg Config) (*Conn, error)
func NewServer(cfg Config, initial []byte) (*Conn, error)

func (c *Conn) LocalID() []byte
func (c *Conn) MaxUDPPayloadSize() int
func (c *Conn) Receive(now Time, batch []Datagram) error
func (c *Conn) Send(now Time, out []Datagram) int
func (c *Conn) NextTimeout() Time
func (c *Conn) HandleTimeout(now Time)

func (c *Conn) Ready() bool
func (c *Conn) Confirmed() bool
func (c *Conn) Pending() bool
func (c *Conn) State() State
func (c *Conn) Err() error
func (c *Conn) CloseWithError(now Time, code uint64, reason string)
func (c *Conn) Close() error

func (c *Conn) OpenStream() (uint64, error)
func (c *Conn) Streams() iter.Seq[uint64]
func (c *Conn) StreamOpen(id uint64) bool
func (c *Conn) Write(id uint64, p []byte, fin bool) (int, error)
func (c *Conn) Read(id uint64, p []byte) (int, bool)

func NewEndpoint(cfg Config, maxConnections int) (*Endpoint, error)
func (e *Endpoint) Connections() iter.Seq[*Conn]
func (e *Endpoint) Receive(now Time, in []AddressedDatagram)
func (e *Endpoint) Send(now Time, out []AddressedDatagram) int
func (e *Endpoint) NextTimeout() Time
func (e *Endpoint) HandleTimeout(now Time)
func (e *Endpoint) Close()
```

### Ownership and batching

- `NewClient` starts the client handshake. Direct `NewServer` copies the IDs from the first Initial. Feed that datagram to `Conn.Receive` after construction. `LocalID` is a connection-owned, read-only view. The caller keeps the TLS configuration immutable while it is in use and provides any required synchronization for shared RNGs.
- `Receive` walks coalesced long-header packets and decrypts into connection-owned scratch. The caller can overwrite all input buffers on return. With an `Endpoint`, supply the source address of each datagram. The endpoint groups adjacent datagrams for the same connection into batches of up to 32, keeps datagram order, and isolates invalid input and per-connection receive errors.
- Give every `Send` entry separate backing storage with capacity at least the configured maximum UDP payload. The first returned entries contain complete datagrams and, for the endpoint, their destination addresses. The caller can reuse their buffers once I/O has consumed them. The transport accounts for each packet as sent at the supplied time. Recovery handles subsequent loss.
- After receive, stream writes, or a deadline, drain `Send` until it returns a short or empty batch. The endpoint gives each active slot a turn, with a rotating start index and up to 32 packets per connection per sweep. The socket adapter uses 32-entry batches.
- `Write` copies the entire accepted input and can commit the final offset. The caller can reuse its slice immediately. `Read` copies contiguous bytes into caller storage and advances flow control. Retain FIN in application state once observed. The slot can be retired during that read or during a later ACK.
- `Ready` reports completion of TLS and installation of application keys. `Confirmed` reports server confirmation or receipt of HANDSHAKE_DONE on the client. `Pending` includes outstanding packets, queued retransmissions, and pending frames. It is useful for observing completion and can stay true while awaiting peer credit or ACKs.
- `Endpoint.Connections` lets the caller poll accepted connections and drive their streams. Use `Endpoint` for packet I/O and timer dispatch on those connections. After `Closed`, the endpoint removes the slot at the next timeout pass. `Close` immediately releases wire state and the TLS driver. Use `CloseWithError` and continue driving the connection to send a close frame and honor the closing period.

### Routing and paths

The server advertises a 12-byte CID with a two-byte connection slot index and a ten-byte random suffix. Incoming 1-RTT and long headers addressed to that CID use one indexed lookup, a full CID comparison, and a source address comparison. A fixed-size key containing the original DCID and source address indexes Initial aliases. The alias map is consulted only on Initials with no matching server-issued CID. Valid-looking Initials can cause temporary connection construction. The endpoint registers the slot and alias only after the Initial authenticates and its frames parse successfully.

Unsupported nonzero versions from long headers with a datagram of at least 1,200 bytes can generate a Version Negotiation response advertising v1. The endpoint bounds the response queue to 32 and reverses the incoming CIDs. The client currently starts only v1 and has no version restart path. The source-address check pins the first path. Stateless reset, Retry, path validation, NAT rebinding, migration, and routing for additional active CIDs are future extensions.

Linux `udp.Serve` runs one endpoint with a bound of 64 connections on the listener. `ServeOne` uses the same endpoint loop with a single slot and stops after a completed transfer. The adapter groups outgoing batches by peer, uses `sendmmsg` and `recvmmsg`, and can combine equal-sized sends with UDP GSO and split UDP GRO receives. Send and receive message storage is separate so pending GRO slices survive an intervening send. Ordinary UDP provides a fallback. The hq responder and filesystem operations run in the socket owner, so slow filesystem reads can delay other connections.

### Payload sizing

`Config.MaxUDPPayloadSize` accepts 1,200 through 9,000 bytes. Zero selects 1,452 bytes, which fits a 1,500-byte path with ordinary IPv4 or IPv6 and UDP headers. Each endpoint advertises its local receive limit as `max_udp_payload_size`. Outgoing packets use the smaller of local and peer caps once the peer parameters arrive. Client Initial datagrams and ack-eliciting server Initial datagrams are padded to at least 1,200 bytes. Initial and Handshake CRYPTO segments stay small enough to retransmit after negotiation of a smaller cap. Application STREAM frames fill the negotiated budget after the packet and frame headers. An ACK that cannot fit can go in the next packet. DPLPMTUD and dynamic per-path caps are future work.

## Memory layout and recovery

Sizes below are from `unsafe.Sizeof` on Go 1.27.3 linux/amd64. They exclude separately allocated backing storage, TLS objects, and AEAD state.

| Type | Bytes | Contents |
| --- | ---: | --- |
| `Conn` | 442,864 | Three inline packet number spaces, eight inline stream slots, connection and CUBIC state, scratch slice header |
| Packet number space | 123,832 | 512 dense sent entries, 512 retry descriptors, 1,024 history entries, two 32 KiB CRYPTO arrays, receive and CRYPTO ranges, packet keys |
| Stream slot | 8,336 | Receive and acknowledged byte ranges, offsets, flow-control and FIN state, and two slice headers |
| Sent packet | 48 | Packet number, send time, size, ACK coverage, and retransmission descriptor |
| Retransmission descriptor | 16 | Kind, stream slot, offset, length, FIN |
| History entry | 16 | Send time and loss/ACK state |
| Range set | 4,104 | Count and room for 256 half-open intervals |
| Endpoint slot | 64 | Connection pointer and original Initial route key |
| `Endpoint` | 3,216 | Listener state and inline Version Negotiation queue, excluding the routing tables |

A whole `Conn` exceeds L1 and can exceed private L2 capacity on some systems. The core usually touches the 1-RTT space, the active prefix of its sent and retry arrays, a few receive ranges, and the active streams. Dense records avoid heap lookups and allocate no metadata on packet arrival, loss, or PTO. The inline layout trades resident memory and connection construction cost for predictable capacities and adjacency. The two handshake spaces retain their inline footprint after key discard. Allocating them separately and releasing them at confirmation would reduce the established footprint. The connection owns a separate decrypt buffer sized to the configured receive limit.

Eight slots bound simultaneous client-initiated bidirectional streams. Wire IDs can advance across the QUIC stream-number range as slots retire. The server extends MAX_STREAMS when it has delivered the receive FIN and all local bytes and the send FIN have been acknowledged. A client that reaches the advertised limit queues STREAMS_BLOCKED. A retired-ID range set handles delayed retransmissions, and retirement removes references from sent and retry descriptors before reusing a slot. The server advertises zero unidirectional streams, and the client advertises zero peer-initiated streams.

A slot lazily allocates two 8 MiB buffers on its first use, one per direction. Reopening a warmed slot reuses those buffers. Retrying frames refers to stream or CRYPTO offsets into owned storage, and reads expose only newly received, contiguous bytes. This layout bounds a single stream to 8 MiB in each direction and reserves up to 128 MiB of backing storage for a connection with all eight slots warmed. Long-lived connections replenish cumulative MAX_DATA and can recycle slots without new stream buffers. A smaller window can be advertised initially with `InitialMaxData` or `InitialMaxStreamData`. Replacing fixed per-slot byte storage with pooled chunks or ring windows is the next step for larger files or many simultaneous connections.

Recovery applies packet and time thresholds, ACK delays, per-space PTO probes, and persistent congestion detection. CUBIC tracks slow start, multiplicative decrease, cubic growth, and the Reno estimate. ACKs cover received packet ranges rather than individual ACK-only packets. Acknowledgment of an ACK-bearing eliciting packet lets the receiver retire the acknowledged receive ranges. Pacing, adaptive reordering thresholds, and broader recovery conformance testing remain open.

## Timer and close model

The owner passes nonnegative, nondecreasing monotonic nanoseconds from a shared epoch. The transport performs no socket or clock reads and creates no Go timers. `NextTimeout` returns the earliest applicable loss, PTO, idle, or termination deadline, or `Never`. Call `HandleTimeout` at expiry and then drain sends. Endpoint deadlines are the minimum across live slots.

The local idle limit is 30 seconds, shortened by a smaller nonzero peer limit and floored at three PTOs. An authenticated receive or the first eliciting send since the last receive restarts the idle deadline. Idle expiry closes silently. A local `CloseWithError` enters `Closing`, sends CONNECTION_CLOSE, and can respond to matching authenticated packets at most once per PTO interval. Before confirmation it can send at multiple available encryption levels. An authenticated peer close moves the connection to `Draining`, which emits no packets, and makes `Err` return a `*PeerClose`. Closing and draining expire after three PTOs. The socket client sends a close after all responses have reached FIN and it has had a chance to send the final ACK. [RFC 9000 §10](https://www.rfc-editor.org/rfc/rfc9000.html#section-10)

## TLS and packet protection

`tls.QUICClient` and `tls.QUICServer` consume ordered CRYPTO bytes and expose transport parameters, keys, and outbound handshake bytes through `NextEvent`. Certificate verification uses `TLS.Time` or the supplied wall-time snapshot. The caller provides randomness and is responsible for any I/O in TLS callbacks or the random source. Initial keys derive from the destination CID. Packet keys support AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305. Normal packet processing reuses key objects, nonces, and header scratch. Installing keys and deriving a new epoch can allocate.

Go 1.27.3 starts an internal handshake goroutine from `tls.QUICConn.Start`. The transport state remains caller-driven, and calls into TLS synchronize at the QUIC event boundary. A literal goroutine-free handshake would require a different standard-library interface. Session tickets are disabled pending transport-parameter and early-data handling.

## Measurement and verification

The benchmark records a two-sided in-memory exchange at fixed simulated times and replays each role in a separate process. It checks the outbound datagram count and bytes for every replay step and verifies the downloaded bytes. Loopback uses two separate workers with real UDP. Both backends count across all threads within each measured process so TLS handshake work is included. Fixture generation is outside the windows, and connection construction belongs to the handshake. The instrumented boundaries, build and run commands, and recorded samples are in [BENCHMARKS.md](BENCHMARKS.md).

RFC vectors exercise protected Initial packets, ChaCha20 headers and payloads, key updates, and variable integers. Transfer tests cover loss, quic-go in both roles, concurrent UDP clients, and 2,000 hq requests on one connection. Allocation tests cover loss and retransmission with all three cipher suites, real established bidirectional traffic, ACK-of-ACK processing, and the endpoint CID routing path.

## Interop roadmap

| Runner scenario | Current implementation and next work |
| --- | --- |
| `handshake`, `transfer` | v1 and hq-interop work in local and quic-go tests. Verify simulator runs against quic-go, quicly, and Quinn. |
| `multiplexing` | Dispatch enabled. Local UDP verifies 2,000 requests and concurrent peers. Run the simulator cross-product and extend stream reset coverage. |
| `retry`, version negotiation | Endpoint sends v1 Version Negotiation for unsupported versions. Add client negotiation, Retry integrity, address tokens, and CID transition rules. |
| `resumption`, `zerortt` | Use TLS session events, restore permitted transport parameters, and add early keys, rejection/replay handling, and an application replay policy. |
| `chacha20`, `keyupdate` | Packet protection and peer-initiated rekey are implemented. Add a way to force TLS 1.3 cipher negotiation and drive locally initiated updates. |
| `ecn`, `rebind-*`, `connectionmigration` | Add per-path state, receive ECN metadata, CID management, address validation, and stateless reset. |
| `v2` | Parameterize packet types, Initial salts and labels, and version-specific negotiation. |
| `http3` | Outside the hq-interop project scope. |

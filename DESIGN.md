# QUIC transport design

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

type Datagram struct {
    Data []byte
    // Private send metadata.
}
type AddressedDatagram struct {
    Datagram
    Addr netip.AddrPort
}
type Config struct {
    TLS *tls.Config
    RequireRetry, EnableSessions, AllowEarlyData bool
    StreamSlots, MaxUDPPayloadSize, PathUDPPayloadLimit int
    StatelessResetKey [32]byte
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
    Frame uint64
    Application bool
    Reason string
}
func (e *PeerClose) Error() string

func NewClient(cfg Config) (*Conn, error)
func NewServer(cfg Config, initial []byte) (*Conn, error)

func (c *Conn) LocalID() []byte
func (c *Conn) PLPMTU() int
func (c *Conn) MaxUDPPayloadSize() int
func (c *Conn) SetPathUDPPayloadLimit(limit int) error
func (d Datagram) ReportTooLarge()
func (c *Conn) Receive(now Time, batch []Datagram) error
func (c *Conn) Send(now Time, out []Datagram) int
func (c *Conn) NextTimeout() Time
func (c *Conn) HandleTimeout(now Time)

func (c *Conn) EarlyReady() bool
func (c *Conn) SessionInfo() SessionInfo
func (c *Conn) UpdateKeys() (bool, error)
func (c *Conn) KeyUpdateConfirmed() bool
func (c *Conn) Ready() bool
func (c *Conn) CanSend1RTT() bool
func (c *Conn) Confirmed() bool
func (c *Conn) Pending() bool
func (c *Conn) State() State
func (c *Conn) Err() error
func (c *Conn) CloseWithError(now Time, code uint64, reason string)
func (c *Conn) Close() error

func (c *Conn) OpenStream() (uint64, error)
func (c *Conn) Streams() iter.Seq[uint64]
func (c *Conn) StreamOpen(id uint64) bool
func (c *Conn) WriteCapacity(id uint64) int
func (c *Conn) Write(id uint64, p []byte, fin bool) (int, error)
func (c *Conn) Read(id uint64, p []byte) (int, bool)

func NewEndpoint(cfg Config, maxConnections int) (*Endpoint, error)
func (e *Endpoint) Connections() iter.Seq[*Conn]
func (e *Endpoint) PeerAddress(c *Conn) netip.AddrPort
func (e *Endpoint) Receive(now Time, in []AddressedDatagram)
func (e *Endpoint) Send(now Time, out []AddressedDatagram) int
func (e *Endpoint) NextTimeout() Time
func (e *Endpoint) HandleTimeout(now Time)
func (e *Endpoint) Close()
```

### Ownership and batching

- `NewClient` starts the client handshake. Direct `NewServer` copies the IDs from the first Initial. Feed that datagram to `Conn.Receive` after construction. `LocalID` is a connection-owned, read-only view. The caller keeps the TLS configuration immutable while it is in use and provides any required synchronization for shared RNGs.
- `Receive` walks coalesced long-header packets and decrypts into connection-owned scratch. The caller can overwrite all input buffers on return. A connection can copy up to four protected Handshake or 1-RTT packets into a buffer allocated on first use. It replays eligible packets in arrival order as their read keys become available. UDP receive credit is applied at datagram arrival. With an `Endpoint`, supply the source address of each datagram. The endpoint groups adjacent datagrams for the same connection and source address into batches of up to 32, keeps datagram order, and isolates invalid input and per-connection receive errors.
- Give every `Send` entry separate backing storage with capacity at least the configured maximum UDP payload. The first returned entries contain complete datagrams and, for the endpoint, their destination addresses. The caller can reuse their buffers once I/O has consumed them. The transport accounts for each packet as sent at the supplied time. Recovery handles subsequent loss.
- After receive, stream writes, or a deadline, drain `Send` until it returns a short or empty batch. The endpoint gives each active slot a turn, with a rotating start index and up to 32 packets per connection per sweep. The socket adapter uses 32-entry batches.
- `Write` copies the entire accepted input and can commit the final offset. The caller can use `WriteCapacity` to size the write and reuse its slice immediately. `Read` copies contiguous bytes into caller storage and advances flow control. Retain FIN in application state once observed. The slot can be retired during that read or during a later ACK.
- `Ready` reports completion of TLS and installation of application keys. `CanSend1RTT` reports application write keys, which servers receive after sending their TLS Finished. `Confirmed` reports server confirmation or receipt of HANDSHAKE_DONE on the client. `Pending` includes outstanding packets, queued retransmissions, and pending frames. It is useful for observing completion and can stay true while awaiting peer credit or ACKs.
- `Endpoint.Connections` lets the caller poll accepted connections and drive their streams. Use `Endpoint` for packet I/O and timer dispatch on those connections. After `Closed`, the endpoint removes the slot at the next timeout pass. `Close` immediately releases wire state and the TLS driver. Use `CloseWithError` and continue driving the connection to send a close frame and honor the closing period.

### Routing and paths

The server advertises a 12-byte CID with a two-byte connection slot index and a ten-byte random suffix. Incoming 1-RTT and long headers addressed to that CID use one indexed lookup, and a full CID comparison. During the handshake, long-header packets must also match the peer address. Short-header packets can be buffered from a new address and replayed with their original source after handshake completion. A fixed-size key containing the original DCID and source address indexes Initial aliases. The alias map is consulted only on Initials with no matching server-issued CID. Valid-looking Initials can cause temporary connection construction. The endpoint registers the slot and alias only after the Initial authenticates and its frames parse successfully.

Unsupported nonzero versions from long headers with a datagram of at least 1,200 bytes can generate a Version Negotiation response advertising the enabled versions. The endpoint bounds the response queue to 32 and reverses the incoming CIDs. Both roles opt into v2 through `Config.EnableVersion2` and authenticate Version Information in the TLS handshake. A client normally starts in v1, and a v2-enabled server can switch the same connection to v2. Clients can start directly in v2 with `Config.StartVersion2`. For incompatible Version Negotiation, the client validates the echoed CIDs and abandons the attempt if it has no mutually supported version. With v2 enabled, it can restart once with the alternate version and validates the switch against the server’s TLS transport parameters. When Retry is enabled, the endpoint issues a stateless token bound to the source address, both connection IDs, the original QUIC version and a ten-second lifetime. It admits the new connection after validating the token and authenticating the Initial. The client verifies the Retry integrity tag, preserves the original DCID and packet number progression, and restarts Initial protection and recovery using the Retry SCID. The client advertises one spare CID so peers can validate a rebound path, and replaces retired IDs on the existing connection. An unknown short-header destination can trigger a smaller Stateless Reset through the same bounded queue. The endpoint derives the reset token from its key and the destination CID. A persistent key lets it reset stale connections after restart. Active migration and server endpoint routing for additional active CIDs remain future extensions.

Peer-address changes after handshake confirmation are accepted only after packet authentication and a new highest-numbered 1-RTT packet containing a non-probing frame. The endpoint sends a PATH_CHALLENGE first on the new path, limits sends to three times received bytes until a matching response, and keeps the last validated address as a fallback while validation runs. Validation packets sent to an alternate peer address carry probing frames only. IP changes reset CUBIC, RTT, and path MTU discovery. Port-only rebindings retain those estimates. NAT rebinding can reuse the existing connection ID under [RFC 9000 §9.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5) when the destination CID and server local address stay the same.

Linux `udp.Serve` runs one endpoint with a bound of 64 connections on the listener. `ServeOne` uses the same endpoint loop with a single slot and stops after a completed transfer. The adapter groups outgoing batches by peer, uses `sendmmsg` and `recvmmsg`, and can combine equal-sized sends with UDP GSO and split UDP GRO receives. Send and receive message storage is separate so pending GRO slices survive an intervening send. Ordinary UDP provides a fallback. The hq responder and filesystem operations run in the socket owner, so slow filesystem reads can delay other connections.

### Path MTU discovery

`Config.MaxUDPPayloadSize` accepts 1,200 through 9,000 bytes and defaults to 1,452. It supplies the receive limit advertised as `max_udp_payload_size` and caps outgoing discovery. The search ceiling is the minimum of this local cap, the peer's advertised receive limit, and any route ceiling supplied by `Config.PathUDPPayloadLimit` or `SetPathUDPPayloadLimit`. A zero route limit lets the UDP adapter derive the ceiling or lets a sans-I/O caller rely on discovery. `PLPMTU()` and `MaxUDPPayloadSize()` report the current outgoing payload size, in bytes. The caller still supplies send buffers sized for the configured maximum so the core can emit probes above the current PLPMTU.

- **BASE** uses 1,200 bytes from the start, including before handshake confirmation. An acknowledged padded client Initial establishes the base for discovery. Otherwise, the first discovery probe validates 1,200 after confirmation. Client Initial datagrams and ack-eliciting server Initial datagrams are padded to at least 1,200 bytes.
- **SEARCHING** tries the exact ceiling first. After a failed ceiling it bisects the remaining range in eight-byte steps, leaving at most seven bytes below the largest usable payload on a stable path without incidental probe loss. Each probe is one 1-RTT packet containing PING, any unconfirmed ACK ranges, and enough PADDING to reach the exact target size. A probe can repeat an ACK while preserving the regular ACK schedule. Only one probe is outstanding. The timer is the greater of one second and three current application-space PTO periods. The QUIC RTT estimate and ACK loss thresholds let the implementation retry sooner than the RFC's suggested generic datagram timer. After three failures at a size, the search lowers the upper bound. An ACK raises the PLPMTU immediately.
- **SEARCH_COMPLETE** uses the largest confirmed size. After 600 seconds the search retries the ceiling if the connection is still active. The transport idle timeout still applies.
- **ERROR** holds the 1,200-byte floor after three unsuccessful base probes. A connection that remains active can retry base validation after a 600-second cooldown. QUIC requires a path that can carry 1,200-byte UDP payloads.

An outstanding probe counts toward bytes in flight and is subject to the congestion window. An ACK or failure releases those bytes. Probe loss contributes neither a congestion event nor a lost packet to persistent congestion. Probes have their own timer and do not by themselves arm recovery PTO. Packet and time thresholds applied by normal ACK processing can also establish probe loss. Three losses of near-full-sized packets without a newer near-full-sized ACK, or three application PTOs with near-full-sized packets outstanding, return the connection to BASE. The window remains in bytes across payload changes, with a two-datagram minimum and a fresh CUBIC epoch. Normal packet losses still enter CUBIC recovery. Retransmission splits queued STREAM and CRYPTO segments when the new payload budget requires it. [RFC 8899 §5](https://www.rfc-editor.org/rfc/rfc8899.html#section-5) · [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14) · [RFC 9002 §7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7)

Linux sets `IP_MTU_DISCOVER=IP_PMTUDISC_PROBE` for IPv4 and `IPV6_MTU_DISCOVER=IPV6_PMTUDISC_PROBE` for IPv6, including the IPv4 setting on dual-stack sockets. The adapter reads `IP_MTU` or `IPV6_MTU` from a connected route socket at connection setup and subtracts 28 or 48 bytes for the base IP and UDP headers. `-path-udp-payload` overrides that route-derived value and `-max-udp-payload` selects the local cap. GSO groups datagrams of the same actual length, so the segment size follows packetization as PLPMTU changes. After a GSO `EMSGSIZE`, the adapter retries individual datagrams. A local `EMSGSIZE` on an individual probe is reported through its send entry with `Datagram.ReportTooLarge()`. Ordinary datagrams rejected this way are recovered by the usual loss machinery. The implementation does not consume ICMP PTB messages directly.

## Memory layout and recovery

The pre-v2 sizes below are from `unsafe.Sizeof` on Go 1.27.3 linux/amd64. They exclude separately allocated backing storage, TLS objects, and AEAD state.

| Type | Bytes | Contents |
| --- | ---: | --- |
| `Conn` | 443,664 | Three inline packet number spaces, eight inline stream slots, connection and CUBIC state, scratch slice header |
| Packet number space | 123,840 | 512 dense sent entries, 512 retry descriptors, 1,024 history entries, two 32 KiB CRYPTO arrays, receive and CRYPTO ranges, packet keys |
| Stream slot | 8,336 | Receive and acknowledged byte ranges, offsets, flow-control and FIN state, and two slice headers |
| Sent packet | 48 | Packet number, send time, size, ACK coverage, and retransmission descriptor |
| Retransmission descriptor | 16 | Kind, stream slot, offset, length, FIN |
| History entry | 16 | Send time and loss/ACK state |
| Range set | 4,104 | Count and room for 256 half-open intervals |
| Endpoint slot | 64 | Connection pointer and original Initial route key |
| `Endpoint` | 5,568 | Listener state and inline Retry and Version Negotiation queue, excluding the routing tables |

A whole `Conn` exceeds L1 and can exceed private L2 capacity on some systems. The core usually touches the 1-RTT space, the active prefix of its sent and retry arrays, a few receive ranges, and the active streams. Dense records avoid heap lookups and allocate no metadata on packet arrival, loss, or PTO. The inline layout trades resident memory and connection construction cost for predictable capacities and adjacency. The two handshake spaces retain their inline footprint after key discard. Allocating them separately and releasing them at confirmation would reduce the established footprint. The connection owns a separate decrypt buffer sized to the configured receive limit.

The default eight slots bound simultaneous client-initiated bidirectional streams. `Config.StreamSlots` can raise the bound to 64. The 0-RTT CLI uses 40 slots to queue the runner workload before the handshake completes. Wire IDs can advance across the QUIC stream-number range as slots retire. The server extends MAX_STREAMS when it has delivered the receive FIN and all local bytes and the send FIN have been acknowledged. A client that reaches the advertised limit queues STREAMS_BLOCKED. A retired-ID range set handles delayed retransmissions, and retirement removes references from sent and retry descriptors before reusing a slot. The server advertises zero unidirectional streams, and the client advertises zero peer-initiated streams.

A slot lazily allocates two rings of 1 MiB each by default. Retiring a stream retains its rings for the next occupant. The write ring holds bytes from the contiguous acknowledgment offset through the application's write offset. Packet descriptors carry absolute offsets, and retransmissions skip bytes whose storage has already been released. The receive ring holds unread data within the advertised MAX_STREAM_DATA window. Reads advance that window and replenish the cumulative MAX_DATA window. Packet data crossing a ring boundary is copied in two spans. Initial receive windows can be reduced with `InitialMaxData` and `InitialMaxStreamData`, and `MaxStreamBytes` sets the ring capacity independently of stream length. Eight warmed default slots retain up to 16 MiB of backing storage. The HQ responder reads files in chunks as the write ring frees space, and the client writes contiguous data to its output as it arrives.

Recovery applies packet and time thresholds, ACK delays, per-space PTO probes, and persistent congestion detection. CUBIC tracks slow start, multiplicative decrease, cubic growth, and the Reno estimate. PTO probes rotate through outstanding packets so fragmented flights can recover without ACKs. Each packet number space tracks the largest ack-eliciting packet received and repeats ACK ranges on outgoing packets until the peer confirms receipt of those ranges. The bounded sent history records the largest packet number covered by each ACK. An acknowledgment of a packet carrying those ranges lets the receiver retire them. Established data sends use a byte budget based on the congestion window and smoothed RTT. Credit accrues up to one 32-datagram batch bounded by the UDP GSO payload limit. The pacer uses deadlines at least 1 ms apart and lets the congestion window and ACK clock regulate traffic when the calculated gap for a standard datagram fits within 1 ms.

Each packet number space starts with a threshold of three packets and 9/8 of the larger of the latest and smoothed RTT, with a 1 ms minimum loss delay. A late ACK for a tracked loss raises the packet threshold to one past the observed reordering distance, up to 12 packets. If the time threshold also fired, the ACK can raise the time multiplier in eighth-RTT steps, up to 2 RTTs. Twelve packets covers the roughly six datagrams that fit in 7 ms on the simulated 10 Mbit/s path with room for bursts. The time cap bounds the added loss detection delay on a path that has shown reordering. An IP change restarts learning for application packets. [RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1)

CUBIC saves its window, recovery boundary, and growth state at each loss-driven reduction. It restores the most recent snapshot when every loss assigned to that reduction has been acknowledged and the current window is still smaller than the saved one. The fixed history ring holds the event tags, so an expired entry prevents proof of full delivery. Queued retransmissions stay queued. Persistent congestion invalidates the snapshot and the collapse to the minimum window stands even if late ACKs arrive. Path recovery resets and PLPMTU changes also invalidate the snapshot. The sender emits Not-ECT and treats a reported CE increase as a veto on undo. [RFC 9438 §4.9](https://www.rfc-editor.org/rfc/rfc9438.html#section-4.9) · [RFC 9002 §7.6](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6)

## Timer and close model

The owner passes nonnegative, nondecreasing monotonic nanoseconds from a shared epoch. The transport performs no socket or clock reads and creates no Go timers. `NextTimeout` returns the earliest applicable loss, PTO, delayed ACK, pacing, path validation, path MTU discovery, idle, or termination deadline, or `Never`. Call `HandleTimeout` at expiry and then drain sends. Endpoint deadlines are the minimum across live slots.

The local idle limit is 30 seconds, shortened by a smaller nonzero peer limit and floored at three PTOs. An authenticated receive or the first eliciting send since the last receive restarts the idle deadline. Idle expiry closes silently. A local `CloseWithError` enters `Closing`, sends CONNECTION_CLOSE, and can respond to matching authenticated packets at most once per PTO interval. Before confirmation it can send at multiple available encryption levels. An authenticated peer close moves the connection to `Draining`, which emits no packets, and makes `Err` return a `*PeerClose`. Closing and draining expire after three PTOs. The socket client sends a close after all responses have reached FIN and it has flushed the final ACK. The single-transfer server can initiate a close after all response data has been acknowledged. An ongoing listener takes its close cue from the peer or its idle deadline because HQ has no end-of-session marker. The socket loops drive the termination deadlines. [RFC 9000 §10](https://www.rfc-editor.org/rfc/rfc9000.html#section-10)

## TLS and packet protection

`tls.QUICClient` and `tls.QUICServer` consume ordered CRYPTO bytes and expose transport parameters, keys, and outbound handshake bytes through `NextEvent`. Certificate and ticket validation use `TLS.Time` or the supplied wall-clock epoch plus the current monotonic timestamp. The caller provides randomness and is responsible for any I/O in TLS callbacks or the random source. Initial keys derive from the destination CID. Packet keys support AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305. Normal packet processing reuses key objects, nonces, and header scratch. Installing keys and deriving a new epoch can allocate.

Go 1.27.3 starts an internal handshake goroutine from `tls.QUICConn.Start`. The transport state remains caller-driven, and calls into TLS synchronize at the QUIC event boundary. The owner accepts this internal TLS goroutine. The transport core starts no goroutines. Session tickets are opt-in. The application supplies the client cache and stable server ticket keys. TLS session events store the transport limits relevant to replayable streams. The server rejects early data if it lowered those limits. The client can queue early writes while `EarlyReady` is true and resends them with 1-RTT keys if TLS rejects early data. Early packets share the application packet number space and use separate packet protection. The HQ CLI enables early data only for GET workloads. The key update API changes 1-RTT protection after handshake confirmation and waits for acknowledgment before permitting another update.

## Measurement and verification

The benchmark records a two-sided in-memory exchange at fixed simulated times and replays each role in a separate process. It checks the outbound datagram count and bytes for every replay step and verifies the downloaded bytes. Loopback uses two separate workers with real UDP. Both backends count across all threads within each measured process so TLS handshake work is included. Fixture generation is outside the windows, and connection construction belongs to the handshake. The instrumented boundaries, build and run commands, and recorded samples are in [BENCHMARKS.md](BENCHMARKS.md).

RFC vectors exercise protected Initial packets, ChaCha20 headers and payloads, key updates, and variable integers. Transfer tests cover loss, quic-go in both roles, concurrent UDP clients, and 2,000 hq requests on one connection. Allocation tests cover loss and retransmission with all three cipher suites, real established bidirectional traffic, ACK-of-ACK processing, the endpoint CID routing path, completed path discovery, and traffic with a probe in flight.

## Interop coverage

The loopback runner exercises HQ with quicly, Quinn and quic-go in both directions, and HTTP/3 between m-quic endpoints. [INTEROP.md](INTEROP.md) records the exact results, peer patches and differences from the Docker and ns-3 runner. NAT rebinding has separate simulator and loopback relay coverage. ECN path handling and active migration remain outside the verified feature set.

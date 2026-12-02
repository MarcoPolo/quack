// Package quic implements a caller-driven QUIC v1 connection.
package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"iter"
	"net/netip"
	"time"
)

type Time int64

const Never Time = 1<<63 - 1

// DatagramSize is the default maximum UDP payload.
const DatagramSize = 1452
const minInitialSize = 1200

// MaxDatagramSize bounds supported configured payloads, including jumbo frames.
const MaxDatagramSize = 9000
const streamLimit = 1 << 20

// MaxConcurrentStreams is the connection's bounded number of active bidirectional streams.
const MaxConcurrentStreams = 8
const maxStreamSlots = 64
const uniStreamSlots = 8
const uniStreamBuffer = 16 << 10
const maxStreamCount = 1 << 60
const maxOffset = 1<<62 - 1
const cryptoLimit = 32 << 10

var ErrProtocol = errors.New("quic: protocol or capacity error")
var ErrIdle = errors.New("quic: idle timeout")
var ErrStream = errors.New("quic: unavailable stream")

// ECN is the IP Explicit Congestion Notification codepoint on receive.
type ECN uint8

const (
	NotECT ECN = iota
	ECT1
	ECT0
	CE
)

const localMaxAckDelay Time = 25e6

type Datagram struct {
	ECN         ECN
	Data        []byte
	probeOwner  *Conn
	probeNumber uint64
	pathAddr    netip.AddrPort
}

type Config struct {
	// EnableVersion2 advertises v2 and lets servers prefer it over v1.
	EnableVersion2 bool
	// StartVersion2 starts a client directly in v2 (requires EnableVersion2).
	StartVersion2 bool
	TLS           *tls.Config
	// RequireRetry makes an Endpoint validate new paths with a Retry token.
	RequireRetry bool
	// StatelessResetKey derives server reset tokens. A zero key is generated
	// from Random for each Endpoint (or standalone server). Keep a configured
	// key private and stable across restarts of the same listener.
	StatelessResetKey [32]byte
	// AllowActiveMigration omits the server's disable_active_migration parameter.
	AllowActiveMigration bool
	// EnableSessions enables TLS tickets. Configure a client session cache and
	// provision stable server TLS ticket keys across accepted connections.
	EnableSessions bool
	// AllowEarlyData enables 0-RTT with single-use tickets on servers.
	// Clients must send only replay-safe work.
	AllowEarlyData bool
	// EarlyDataReplayCache optionally shares server 0-RTT tickets across
	// listeners. By default each Endpoint has its own cache, and standalone
	// NewServer connections share a process-wide cache.
	EarlyDataReplayCache *EarlyDataReplayCache
	// SessionSettings optionally records and checks server application settings
	// in tickets. Use it when the application has limits that constrain 0-RTT.
	SessionSettings SessionSettings
	// StreamSlots defaults to MaxConcurrentStreams and can be raised to 64.
	StreamSlots int
	// MaxDatagramFrameSize is the largest DATAGRAM frame accepted, including
	// its frame header. Zero disables reception. RFC 9221 recommends 65535.
	MaxDatagramFrameSize uint64
	// MaxUDPPayloadSize defaults to DatagramSize.
	MaxUDPPayloadSize int
	// PathUDPPayloadLimit overrides the route-derived outgoing ceiling when nonzero.
	PathUDPPayloadLimit int
	// Random supplies connection IDs and all TLS randomness.
	Random io.Reader
	// WallTime supplies wall time at monotonic time zero when TLS.Time is nil.
	WallTime time.Time
	// MaxStreamBytes bounds each stream's send and receive buffers.
	// Zero retains the default of 1 MiB.
	MaxStreamBytes int
	// Zero initial windows use the configured maximum.
	InitialMaxData, InitialMaxStreamData uint64
	// Zero maxima use the full bounded receive capacity.
	MaxData, MaxStreamData uint64
	// EnableSenderStats collects optional send diagnostics for each connection.
	EnableSenderStats bool
}

func (cfg Config) streamCapacity() int {
	if cfg.MaxStreamBytes == 0 {
		return streamLimit
	}
	return cfg.MaxStreamBytes
}

func (cfg Config) validStreamLimits() bool {
	if cfg.StreamSlots < 0 || cfg.StreamSlots > maxStreamSlots || cfg.MaxStreamBytes < 0 {
		return false
	}
	capacity, slots := uint64(cfg.streamCapacity()), uint64(cfg.streamSlots())
	if capacity > maxOffset/slots {
		return false
	}
	connMax, streamMax := cfg.receiveMaxima()
	return connMax <= capacity*slots && streamMax <= capacity &&
		cfg.InitialMaxData <= connMax && cfg.InitialMaxStreamData <= streamMax
}

func (cfg Config) receiveMaxima() (conn, stream uint64) {
	conn, stream = cfg.MaxData, cfg.MaxStreamData
	if stream == 0 {
		stream = uint64(cfg.streamCapacity())
	}
	if conn == 0 {
		conn = uint64(cfg.streamSlots()) * uint64(cfg.streamCapacity())
	}
	return
}

type segment struct {
	offset uint64
	length uint16
	stream uint8
	kind   byte
	fin    bool
}
type sentPacket struct {
	pn   uint64
	time Time
	size int
	body segment
}

type earlyStreamSegments [3]segment
type lossStatus uint8

const (
	packetOutstanding lossStatus = iota
	packetAcked
	packetLost
)

type packetHistory struct {
	time                Time
	ackThrough          uint64 // Largest packet number carried in an ACK, plus one.
	lossEvent           uint32
	status              lossStatus
	rttKnown, eliciting bool
	timeThresholdLoss   bool
	resetStream         uint8 // Stream slot plus one, or zero.
	retirePeerCID       uint8 // Retirement slot plus one, or zero.
	crypto              cryptoSpan
}

// The zero value encodes the RFC 9002 defaults.
type reorderingThresholds struct {
	packets, time uint8
}

const sentPacketLimit = 512

type space struct {
	history                                             [1024]packetHistory
	historyFloor, ackedThrough, persistentEnd, oldestPN uint64
	oldKeyUntil, lastEliciting                          Time
	active                                              int
	rxNext, rxOld, txNext                               packetKey
	rxPhase, txPhase                                    bool
	phaseStart                                          uint64 // Lowest packet number authenticated with the current read key after an update.
	largestOldPN                                        uint64 // Highest packet number authenticated with the previous read key.
	txPhaseStart                                        uint64
	rx, tx                                              packetKey
	recv                                                ranges
	largestEliciting                                    uint64 // Largest received ack-eliciting packet number, plus one.
	ack, ackHasNonPing, ackOnlySent                     bool
	ackCount                                            uint8
	ackAt, largestReceivedAt                            Time
	receivedECN                                         [4]uint64
	reportedCE                                          uint64 // Highest cumulative CE count reported by the peer.
	next, largestAck                                    uint64 // largest acknowledged plus one
	reordering                                          reorderingThresholds
	sent                                                [sentPacketLimit]sentPacket
	// Allocate only when a 0-RTT packet carries additional STREAM frames.
	earlyStreams map[uint64]earlyStreamSegments
	// A new flight can be lost while earlier retransmissions are still
	// queued, particularly when fitting a retry into a packet splits it.
	retry                   [2 * sentPacketLimit]segment
	retries                 int
	probeCursor             uint64
	cryptoIn, cryptoOut     [cryptoLimit]byte
	cryptoRanges            ranges
	cryptoRead, cryptoWrite uint64
	// Pending CRYPTO is the subset of unacknowledged bytes that are
	// unsent or declared lost. PendingFrom is cryptoWrite when none remain.
	cryptoUnacked, cryptoPending       cryptoOffsets
	cryptoPendingFrom, cryptoProbeFrom uint64
	discarded                          bool
}
type stream struct {
	recvHigh, localLimit                 uint64
	maxStreamDataSent                    uint64
	window                               uint64
	windowUpdate                         receiveWindowUpdate
	advertiseLimit                       bool
	id                                   uint64
	in, out                              []byte
	recv, acked                          ranges
	read, write, sent                    uint64
	final                                uint64
	peerLimit                            uint64
	opened, finish, finSent, finReceived bool
	finAcked, finRead, receivedEarly     bool
	recvReset, resetRead, stopReported   bool
	recvResetCode, sendResetCode         uint64
	firstResetPN                         uint64
	sendReset, stopSending               streamSendReset
	stopCode                             uint64
}
type Conn struct {
	versions                                                 versionState
	close                                                    closeState
	path                                                     pathState
	clientCIDs                                               clientCIDs
	peerCIDs                                                 peerCIDState
	localResetToken                                          [resetTokenLen]byte
	keyUpdatePing                                            bool
	authFailures, integrityLimit                             uint64
	sessions, allowEarly, earlyRejected, earlyAccepted       bool
	earlyReplay                                              *EarlyDataReplayCache
	early                                                    packetKey
	earlyLimits                                              sessionLimits
	sessionSettings                                          SessionSettings
	earlyUntil                                               Time
	session                                                  SessionInfo
	streamCursor                                             int
	nextBidi, localBidi, maxBidiSent, blockedAt              uint64
	advertiseBidi, advertiseBlocked                          bool
	retired, retiredUni                                      ranges
	nextUni, localUni, maxUniSent, uniBlockedAt              uint64
	advertiseUni, advertiseUniBlocked                        bool
	peerUni, peerUniData                                     uint64
	bidiSlots                                                int
	protocol                                                 string
	recvTotal, consumed, localData, streamWindow, connWindow uint64
	maxDataSent                                              uint64
	streamCapacity                                           uint64
	maxConnWindow, maxStreamWindow, currentConnWindow        uint64
	connWindowUpdate                                         receiveWindowUpdate
	advertiseData                                            bool
	started, peerValidated                                   bool
	antiDeadlockStart, appLimitedSince                       Time
	idleAt, idlePeriod, lastReceive                          Time
	sentSinceReceive                                         bool
	tls                                                      *tls.QUICConn
	server, ready, confirmed, handshakeDone, validated       bool
	earlyHandshakeProbe                                      bool
	local, remote, original                                  [20]byte
	localLen, remoteLen, originalLen                         int
	gotRemote                                                bool
	allowActiveMigration, peerDisableActiveMigration         bool
	retryID                                                  [20]byte
	retryLen, retryTokenLen                                  int
	retryToken                                               [512]byte
	spaces                                                   [3]space
	streams                                                  []stream
	inlineStreams                                            [MaxConcurrentStreams + 2*uniStreamSlots]stream
	peerData, peerStream, peerBidi, dataSent                 uint64
	receivedBytes, sentBytes                                 int
	inFlight                                                 int
	cubicState
	undo                                congestionUndo
	recoveryStats                       RecoveryStats
	senderStats                         *senderStats
	pacing                              pacer
	pacingBlocked                       bool
	pacingLimit                         int
	srtt, rttvar, minRTT, latestRTT     Time
	ptoCount                            uint
	ackExponent                         uint
	maxAckDelay                         Time
	probes                              [3]uint8
	now                                 Time
	err                                 error
	scratch                             []byte
	deferred                            *deferredPackets
	mtu                                 pathMTU
	udpPayload, peerPayload             int
	localDatagramSize, peerDatagramSize uint64
	datagramIn, datagramOut             datagramQueue
}

func NewClient(cfg Config) (*Conn, error) {
	version := Version1
	if cfg.StartVersion2 {
		if !cfg.EnableVersion2 {
			return nil, ErrProtocol
		}
		version = Version2
	}
	c, err := newConn(cfg, nil, nil, false, 0, nil, version)
	if err == nil && cfg.EnableVersion2 {
		restartConfig := cfg
		c.versions.restartConfig = &restartConfig
	}
	return c, err
}

// NewServer reads the connection IDs from the first Initial. The caller
// still needs to pass that datagram to Receive.
func NewServer(cfg Config, initial []byte) (*Conn, error) {
	return newServer(cfg, initial, 0, nil)
}

func newServer(cfg Config, initial []byte, slot int, original []byte) (*Conn, error) {
	if len(initial) < minInitialSize {
		return nil, ErrProtocol
	}
	version := binary.BigEndian.Uint32(initial[1:5])
	if !supportsVersion(version, cfg.EnableVersion2) || initial[0]&0xc0 != 0xc0 || packetKind(initial[0], version) != 0 {
		return nil, ErrProtocol
	}
	_, dst, src, ok := longHeader(initial)
	if !ok || len(dst) < 8 {
		return nil, ErrProtocol
	}
	return newConn(cfg, dst, src, true, slot, original, version)
}

func newConn(cfg Config, dst, src []byte, server bool, slot int, original []byte, version uint32) (*Conn, error) {
	if cfg.TLS == nil || cfg.Random == nil || !cfg.validStreamLimits() || cfg.MaxDatagramFrameSize > maxOffset {
		return nil, ErrProtocol
	}
	if cfg.MaxUDPPayloadSize == 0 {
		cfg.MaxUDPPayloadSize = DatagramSize
	}
	if cfg.MaxUDPPayloadSize < minInitialSize || cfg.MaxUDPPayloadSize > MaxDatagramSize ||
		cfg.PathUDPPayloadLimit != 0 && cfg.PathUDPPayloadLimit < minInitialSize {
		return nil, ErrProtocol
	}
	c := new(Conn)
	if err := c.initConn(cfg, dst, src, server, slot, original, version); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Conn) initConn(cfg Config, dst, src []byte, server bool, slot int, original []byte, version uint32) error {
	*c = Conn{udpPayload: cfg.MaxUDPPayloadSize, peerPayload: MaxDatagramSize, now: c.now,
		mtu:     pathMTU{size: minInitialSize, route: pathPayloadLimit(cfg.PathUDPPayloadLimit), target: minInitialSize},
		scratch: make([]byte, cfg.MaxUDPPayloadSize), server: server, localLen: 8,
		cubicState:  cubicState{cwnd: initialCwnd(minInitialSize), ssthresh: 1 << 30, recoveryStart: -1, cubicEpoch: -1},
		ackExponent: 3, maxAckDelay: 25e6, idlePeriod: 30e9, idleAt: 30e9, appLimitedSince: -1}
	c.allowActiveMigration = cfg.AllowActiveMigration
	c.localDatagramSize = cfg.MaxDatagramFrameSize
	c.versions = versionState{original: version, current: version, enabled: cfg.EnableVersion2}
	if cfg.EnableSenderStats {
		c.senderStats = &senderStats{SenderStats: SenderStats{PeakCwnd: c.cwnd}}
	}
	c.sessions, c.allowEarly = cfg.EnableSessions, cfg.EnableSessions && cfg.AllowEarlyData
	if server && c.allowEarly {
		c.sessionSettings = cfg.SessionSettings
		c.earlyReplay = cfg.EarlyDataReplayCache
		if c.earlyReplay == nil {
			c.earlyReplay = &standaloneEarlyDataReplayCache
		}
	}
	c.bidiSlots = cfg.streamSlots()
	c.localUni, c.maxUniSent = uniStreamSlots, uniStreamSlots
	if slots := c.bidiSlots + 2*uniStreamSlots; slots <= len(c.inlineStreams) {
		c.streams = c.inlineStreams[:slots]
	} else {
		c.streams = make([]stream, slots)
	}
	c.streamCapacity = uint64(cfg.streamCapacity())
	c.maxConnWindow, c.maxStreamWindow = cfg.receiveMaxima()
	c.streamWindow, c.connWindow = cfg.InitialMaxStreamData, cfg.InitialMaxData
	if c.streamWindow == 0 {
		c.streamWindow = c.maxStreamWindow
	}
	if c.connWindow == 0 {
		c.connWindow = c.maxConnWindow
	}
	c.currentConnWindow = c.connWindow
	c.localData, c.maxDataSent = c.connWindow, c.connWindow
	if server {
		c.localBidi = uint64(c.bidiSlots)
		c.maxBidiSent = c.localBidi
	}

	var prefix int
	if slot != 0 {
		c.localLen = endpointCIDLen
		binary.BigEndian.PutUint16(c.local[:2], uint16(slot))
		prefix = 2
	}
	if _, err := io.ReadFull(cfg.Random, c.local[prefix:c.localLen]); err != nil {
		return err
	}
	if !server {
		c.originalLen = 8
		if _, err := io.ReadFull(cfg.Random, c.original[:c.originalLen]); err != nil {
			return err
		}
		c.path.random = cfg.Random
		c.clientCIDs.entries[0] = clientCID{id: [8]byte(c.local[:c.localLen]), valid: true}
		c.clientCIDs.next = 1
		dst = c.original[:c.originalLen]
		src = dst
		c.validated = true
	}
	if original != nil {
		c.retryLen = copy(c.retryID[:], dst)
		c.originalLen = copy(c.original[:], original)
		c.validated = true
	} else {
		c.originalLen = copy(c.original[:], dst)
	}
	if server {
		if cfg.StatelessResetKey == ([32]byte{}) {
			if _, err := io.ReadFull(cfg.Random, cfg.StatelessResetKey[:]); err != nil {
				return err
			}
		}
		c.localResetToken = statelessResetToken(cfg.StatelessResetKey, c.LocalID())
		c.setInitialPeerCID(src)
	} else {
		c.remoteLen = copy(c.remote[:], src)
	}
	if err := c.setInitialKeys(version); err != nil {
		return err
	}
	t := cfg.TLS.Clone()
	t.Rand = cfg.Random
	if t.Time == nil {
		wall := cfg.WallTime
		t.Time = func() time.Time { return wall.Add(time.Duration(c.now)) }
	}
	t.MinVersion = tls.VersionTLS13
	if c.sessions {
		c.configureVersionedSessions(t)
	} else if cfg.EnableVersion2 {
		t.ClientSessionCache = nil
	}
	t.SessionTicketsDisabled = t.SessionTicketsDisabled || !c.sessions
	tc := &tls.QUICConfig{TLSConfig: t, EnableSessionEvents: c.sessions}
	if server {
		c.tls = tls.QUICServer(tc)
	} else {
		c.tls = tls.QUICClient(tc)
	}
	if !server || !cfg.EnableVersion2 {
		c.tls.SetTransportParameters(c.parameters())
	}
	if err := c.tls.Start(context.Background()); err != nil {
		c.tls.Close()
		return err
	}
	if err := c.tlsEvents(); err != nil {
		c.tls.Close()
		return err
	}
	return nil
}

func (c *Conn) parameters() []byte {
	var p []byte
	if c.server {
		p = append(p, 0, byte(c.originalLen))
		p = append(p, c.original[:c.originalLen]...)
		p = append(p, 2, resetTokenLen)
		p = append(p, c.localResetToken[:]...)
		if c.retryLen != 0 {
			p = append(p, 16, byte(c.retryLen))
			p = append(p, c.retryID[:c.retryLen]...)
		}
	}
	p = append(p, 15, byte(c.localLen))
	p = append(p, c.local[:c.localLen]...)
	for _, param := range [...]struct{ id, value uint64 }{
		{1, 30000}, {3, uint64(c.udpPayload)}, {4, c.connWindow}, {5, c.streamWindow}, {6, c.streamWindow},
		{7, c.uniWindow()}, {8, c.localBidi}, {9, c.localUni}, {10, 3}, {11, uint64(localMaxAckDelay / Time(time.Millisecond))},
		{activeConnectionIDLimitParam, activeConnectionIDLimit},
		{maxDatagramFrameSizeParam, c.localDatagramSize},
	} {
		if param.id == maxDatagramFrameSizeParam && param.value == 0 {
			continue
		}
		var buf [8]byte
		v := varint(buf[:0], param.value)
		p = varint(p, param.id)
		p = varint(p, uint64(len(v)))
		p = append(p, v...)
	}
	if c.server && !c.allowActiveMigration {
		p = append(p, 0x0c, 0) // disable_active_migration (RFC 9000 §18.2)
	}
	return c.appendVersionInformation(p)
}

// PeerDisableActiveMigration reports whether the peer forbids active migration.
func (c *Conn) PeerDisableActiveMigration() bool { return c.peerDisableActiveMigration }

func (c *Conn) peerParameters(p []byte) error {
	r := reader{b: p}
	var seen, datagramSize uint64
	var resetToken []byte
	peerCIDLimit := uint64(defaultActiveConnectionIDLimit)
	for len(r.b) > 0 {
		id := r.v()
		data := r.take(r.v())
		if r.bad {
			return errTransportParameter
		}
		if id < 64 {
			bit := uint64(1) << id
			if seen&bit != 0 {
				return errTransportParameter
			}
			seen |= bit
		}
		switch id {
		case versionInformation:
			if c.versions.enabled {
				if err := c.peerVersionInformation(data); err != nil {
					return err
				}
			}
		case 0:
			if c.server || !bytes.Equal(data, c.original[:c.originalLen]) {
				return errTransportParameter
			}
		case 2: // stateless_reset_token
			if c.server || len(data) != resetTokenLen {
				return errTransportParameter
			}
			resetToken = data
		case 12: // disable_active_migration
			if len(data) != 0 {
				return errTransportParameter
			}
		case 13: // preferred_address
			const addrFieldsLen = 4 + 2 + 16 + 2
			const fixedLen = addrFieldsLen + 1 + resetTokenLen
			if c.server || c.peerCIDs.initial.length == 0 || len(data) < fixedLen {
				return errTransportParameter
			}
			cidLen := int(data[addrFieldsLen])
			if cidLen == 0 || cidLen > 20 || len(data) != fixedLen+cidLen {
				return errTransportParameter
			}
		case 16:
			if c.server || c.retryLen == 0 || !bytes.Equal(data, c.retryID[:c.retryLen]) {
				return errTransportParameter
			}
		case 15:
			initial := &c.peerCIDs.initial
			if !bytes.Equal(data, initial.id[:initial.length]) {
				return errTransportParameter
			}
		case 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, activeConnectionIDLimitParam, maxDatagramFrameSizeParam:
			v := reader{b: data}
			n := v.v()
			if v.bad || len(v.b) != 0 {
				return errTransportParameter
			}
			switch id {
			case 1:
				if n != 0 && n < 30000 {
					c.idlePeriod = Time(n) * 1e6
				}
			case 3:
				if n < minInitialSize {
					return errTransportParameter
				}
				c.peerPayload = int(min(n, MaxDatagramSize))
			case 4:
				c.peerData = n
			case 5:
				if c.server {
					c.peerStream = n
				}
			case 6:
				if !c.server {
					c.peerStream = n
				}
			case 7:
				c.peerUniData = n
			case 8, 9:
				if n > maxStreamCount {
					return errTransportParameter
				}
				if id == 8 {
					c.peerBidi = n
				} else {
					c.peerUni = n
				}
			case 10:
				if n > 20 {
					return errTransportParameter
				}
				c.ackExponent = uint(n)
			case 11:
				if n >= 1<<14 {
					return errTransportParameter
				}
				c.maxAckDelay = Time(n) * 1e6
			case maxDatagramFrameSizeParam:
				datagramSize = n
			case activeConnectionIDLimitParam:
				if n < defaultActiveConnectionIDLimit {
					return errTransportParameter
				}
				peerCIDLimit = n
			}
		}
	}
	if (c.versions.current == Version2 || c.versions.current != c.versions.original) && seen&(1<<versionInformation) == 0 {
		return errVersionNegotiation
	}
	if seen&(1<<15) == 0 || (!c.server && (seen&1 == 0 || (seen&(1<<16) != 0) != (c.retryLen != 0))) {
		return errTransportParameter
	}
	c.peerDisableActiveMigration = seen&(1<<12) != 0
	c.peerCIDs.limit = peerCIDLimit
	c.peerDatagramSize = datagramSize
	if resetToken != nil {
		token := [resetTokenLen]byte(resetToken)
		p := &c.peerCIDs
		p.initial.token, p.initial.hasToken = token, true
		p.active[0].token, p.active[0].hasToken = token, true
	}
	if !c.server {
		return c.supplyClientCIDs(0)
	}
	return nil
}
func levelIndex(l tls.QUICEncryptionLevel) int {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return 0
	case tls.QUICEncryptionLevelHandshake:
		return 1
	case tls.QUICEncryptionLevelApplication:
		return 2
	default:
		return -1
	}
}

var levels = [...]tls.QUICEncryptionLevel{tls.QUICEncryptionLevelInitial, tls.QUICEncryptionLevelHandshake, tls.QUICEncryptionLevelApplication}

func (c *Conn) tlsEvents() error {
	var reserved earlyDataTicketID
	defer func() {
		// TLS emits the early read key in this event drain only after it
		// validates the binder and accepts 0-RTT. A plain resumption or
		// a failed handshake before that point leaves the ticket usable.
		if reserved.serial != 0 {
			c.earlyReplay.release(reserved)
		}
	}()
	for {
		e := c.tls.NextEvent()
		switch e.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			if e.Kind == tls.QUICSetReadSecret && (e.Level != tls.QUICEncryptionLevelEarly || c.allowEarly) {
				if err := c.checkIntegrityLimit(e.Suite); err != nil {
					return err
				}
			}
			if e.Level == tls.QUICEncryptionLevelEarly {
				if c.allowEarly {
					if err := c.early.initVersion(e.Suite, e.Data, c.versions.original); err != nil {
						return err
					}
					reserved = earlyDataTicketID{}
					if c.server {
						c.earlyAccepted = true
					}
				}
				continue
			}
			i := levelIndex(e.Level)
			if i < 0 {
				continue
			}
			key := &c.spaces[i].rx
			if e.Kind == tls.QUICSetWriteSecret {
				key = &c.spaces[i].tx
			}
			if err := key.initVersion(e.Suite, e.Data, c.versions.current); err != nil {
				return err
			}
			if i == 2 {
				next := &c.spaces[i].rxNext
				if e.Kind == tls.QUICSetWriteSecret {
					next = &c.spaces[i].txNext
					if c.server {
						state := c.tls.ConnectionState()
						c.protocol = state.NegotiatedProtocol
						c.session.Resumed, c.session.CipherSuite = state.DidResume, state.CipherSuite
					}
				}
				if err := key.next(next); err != nil {
					return err
				}
			}
		case tls.QUICWriteData:
			i := levelIndex(e.Level)
			if i < 0 {
				return errInternal
			}
			s := &c.spaces[i]
			// With accepted ECH, TLS alone can read the inner ClientHello.
			// Keep the original version if HRR precedes its parameters.
			if i == 0 && c.server && c.versions.enabled && c.versions.current == Version1 && s.cryptoWrite == 0 &&
				!c.versions.peerParametersReceived && !c.tls.ConnectionState().ECHAccepted {
				if err := c.negotiateBeforeHelloRetry(s.cryptoIn[:s.cryptoRead]); err != nil {
					return err
				}
			}
			if len(e.Data) > len(s.cryptoOut)-int(s.cryptoWrite) {
				return errInternal
			}
			s.writeCrypto(e.Data)
		case tls.QUICTransportParameters:
			if err := c.peerParameters(e.Data); err != nil {
				return err
			}
			c.versions.peerParametersReceived = true
		case tls.QUICResumeSession:
			reserved = c.resumeSession(e.SessionState)
		case tls.QUICStoreSession:
			e.SessionState.Extra = append(e.SessionState.Extra, c.remoteLimits().encode())
			if err := c.tls.StoreSession(e.SessionState); err != nil {
				return err
			}
		case tls.QUICRejectedEarlyData:
			c.discardEarly()
		case tls.QUICHandshakeDone:
			state := c.tls.ConnectionState()
			if state.NegotiatedProtocol == "" {
				return tls.AlertError(120) // no_application_protocol
			}
			if !c.server && !c.earlyRejected && c.early.aead != nil && !c.remoteLimits().permits(c.earlyLimits) {
				return ErrProtocol
			}
			c.protocol = state.NegotiatedProtocol
			c.ready = true
			c.session.Resumed, c.session.CipherSuite = state.DidResume, state.CipherSuite
			if c.server {
				c.confirmed = true
				c.handshakeDone = true
				c.discard(1)
				c.earlyUntil = c.now + 3*c.ptoPeriod(2)
				if c.sessions {
					opts := tls.QUICSessionTicketOptions{EarlyData: c.allowEarly, Extra: c.ticketExtra()}
					if err := c.tls.SendSessionTicket(opts); err != nil {
						return err
					}
				}
			} else {
				c.early = packetKey{}
				initial := &c.spaces[0]
				if initial.largestAck > initial.historyFloor {
					// An acknowledged client Initial was padded to the base
					// size. Start discovery at the ceiling on confirmation.
					c.beginPMTUSearch()
				}
			}
		case tls.QUICErrorEvent:
			return e.Err
		case tls.QUICTransportParametersRequired:
			if !c.server || !c.versions.enabled {
				return errInternal
			}
			c.tls.SetTransportParameters(c.parameters())
		}
	}
}

// MaxUDPPayloadSize returns the current outgoing payload limit.
func (c *Conn) MaxUDPPayloadSize() int {
	if c.udpPayload == 0 {
		return DatagramSize
	}
	return c.mtu.size
}

// StreamSlots reports the number of local stream slots.
func (c *Conn) StreamSlots() int {
	if c.bidiSlots == 0 {
		return len(c.streams)
	}
	return min(c.bidiSlots, len(c.streams))
}

func (cfg Config) streamSlots() int {
	if cfg.StreamSlots == 0 {
		return MaxConcurrentStreams
	}
	return cfg.StreamSlots
}

func (c *Conn) Ready() bool     { return c.ready }
func (c *Conn) Confirmed() bool { return c.confirmed }
func (c *Conn) Err() error      { return c.err }
func (c *Conn) LocalID() []byte { return c.local[:c.localLen:c.localLen] }

// OpenStream opens the next client-initiated bidirectional stream.
func (c *Conn) OpenStream() (uint64, error) {
	if c.server || (!c.ready && !c.EarlyReady()) || c.close.state != Active {
		return 0, ErrStream
	}
	if c.nextBidi >= c.peerBidi {
		if c.blockedAt != c.peerBidi+1 {
			c.blockedAt = c.peerBidi + 1
			c.advertiseBlocked = true
		}
		return 0, ErrStream
	}
	id := c.nextBidi * 4
	if c.initStream(id) == nil {
		return 0, ErrStream
	}
	c.nextBidi++
	return id, nil
}

// NegotiatedProtocol returns the TLS ALPN once application write keys are installed.
func (c *Conn) NegotiatedProtocol() string { return c.protocol }

// CanSend1RTT reports whether the connection has application write keys.
func (c *Conn) CanSend1RTT() bool {
	return c.close.state == Active && c.spaces[2].tx.aead != nil
}

// OpenUniStream opens the next locally initiated unidirectional stream.
// A server can open streams with 1-RTT write keys before it receives Finished.
func (c *Conn) OpenUniStream() (uint64, error) {
	if c.close.state != Active || !c.ready && (!c.server || !c.CanSend1RTT()) {
		return 0, ErrStream
	}
	if c.nextUni >= c.peerUni {
		if c.uniBlockedAt != c.peerUni+1 {
			c.uniBlockedAt, c.advertiseUniBlocked = c.peerUni+1, true
		}
		return 0, ErrStream
	}
	id := c.nextUni*4 + 2
	if c.server {
		id++
	}
	if c.initStream(id) == nil {
		return 0, ErrStream
	}
	c.nextUni++
	return id, nil
}

func (c *Conn) localStream(id uint64) bool { return (id&1 != 0) == c.server }
func (c *Conn) uniWindow() uint64          { return min(c.streamWindow, uniStreamBuffer) }
func (c *Conn) canRead(id uint64) bool     { return id&2 == 0 || !c.localStream(id) }
func (c *Conn) canWrite(id uint64) bool    { return id&2 == 0 || c.localStream(id) }

func (c *Conn) streamSlotsFor(id uint64) []stream {
	if id&2 == 0 {
		return c.streams[:c.StreamSlots()]
	}
	if c.bidiSlots == 0 {
		return nil
	}
	start := c.bidiSlots
	if !c.localStream(id) {
		start += uniStreamSlots
	}
	return c.streams[start : start+uniStreamSlots]
}

func (c *Conn) initStream(id uint64) *stream {
	slots := c.streamSlotsFor(id)
	for i := range slots {
		s := &slots[i]
		if s.opened {
			continue
		}
		capacity, window := c.streamCapacity, c.streamWindow
		if id&2 != 0 {
			capacity, window = min(capacity, uniStreamBuffer), c.uniWindow()
		}
		if c.canRead(id) && s.in == nil {
			s.in = make([]byte, capacity)
		}
		if c.canWrite(id) && s.out == nil {
			s.out = make([]byte, capacity)
		}
		s.id, s.opened, s.localLimit, s.window = id, true, window, window
		s.maxStreamDataSent = window
		return s
	}
	return nil
}

func (c *Conn) streamFor(id uint64) *stream {
	slots := c.streamSlotsFor(id)
	for i := range slots {
		s := &slots[i]
		if s.opened && s.id == id {
			return s
		}
	}
	return nil
}

func (c *Conn) StreamOpen(id uint64) bool { return c.close.state == Active && c.streamFor(id) != nil }

// StreamSendOpen reports whether the application can still write to id.
func (c *Conn) StreamSendOpen(id uint64) bool {
	s := c.streamFor(id)
	return c.close.state == Active && s != nil && c.canWrite(id) && !s.finish && s.sendReset == resetNone
}

// StreamReceiveOpen reports whether id can still receive new data.
func (c *Conn) StreamReceiveOpen(id uint64) bool {
	s := c.streamFor(id)
	return c.close.state == Active && s != nil && c.canRead(id) && !s.recvReset &&
		!(s.finReceived && s.recv.contiguous() == s.final) && s.stopSending == resetNone
}

// Streams enumerates the IDs of currently active streams. The caller can
// read and write those streams and must serialize other connection calls.
func (c *Conn) Streams() iter.Seq[uint64] {
	return func(yield func(uint64) bool) {
		if c.close.state == Active {
			for i := range c.streams {
				s := &c.streams[i]
				if s.opened && !yield(s.id) {
					return
				}
			}
		}
	}
}

func (c *Conn) retireStream(s *stream) {
	if (c.canRead(s.id) && !s.finRead && !s.resetRead) ||
		(s.stopSending != resetNone && !s.stopReported) || (c.canWrite(s.id) && !s.sendDone()) {
		return
	}
	if s.id&2 == 0 {
		c.retired.add(s.id/4, s.id/4+1)
		if c.server && c.localBidi < maxStreamCount {
			c.localBidi++
			c.advertiseBidi = true
		}
	} else if !c.localStream(s.id) {
		c.retiredUni.add(s.id/4, s.id/4+1)
		if c.localUni < maxStreamCount {
			c.localUni++
			c.advertiseUni = true
		}
	}
	c.clearStreamSegments(s, 0)
	*s = stream{in: s.in, out: s.out}
}

// Clear outstanding and queued references of a frame type, or all references
// when kind is zero. Outstanding packets still count for loss and congestion.
func (c *Conn) clearStreamSegments(s *stream, kind byte) {
	space := &c.spaces[2]
	for i := range space.sent[:space.active] {
		p := &space.sent[i]
		if c.refersTo(p.body, s, kind) {
			p.body = segment{kind: 1}
		}
	}
	if kind == 0 || kind == 8 {
		for pn, extra := range space.earlyStreams {
			for j := range extra {
				if c.refersTo(extra[j], s, kind) {
					extra[j] = segment{}
				}
			}
			space.earlyStreams[pn] = extra
		}
	}
	n := 0
	for _, p := range space.retry[:space.retries] {
		if !c.refersTo(p, s, kind) {
			space.retry[n] = p
			n++
		}
	}
	space.retries = n
}

func (c *Conn) refersTo(p segment, s *stream, kind byte) bool {
	return (kind == 0 || p.kind == kind) && (p.kind == 4 || p.kind == 5 || p.kind == 8 || p.kind == 0x11) && &c.streams[p.stream] == s
}

// StreamBytesSent reports the number of bytes packetized on an active stream.
func (c *Conn) StreamBytesSent(id uint64) uint64 {
	if s := c.streamFor(id); s != nil {
		return s.sent
	}
	return 0
}

// StreamWritePending reports whether the stream's data, FIN or RESET_STREAM
// still needs to be sent or acknowledged.
func (c *Conn) StreamWritePending(id uint64) bool {
	s := c.streamFor(id)
	if s == nil || !c.canWrite(id) {
		return false
	}
	if s.sendReset != resetNone {
		return s.sendReset != resetAcked
	}
	return s.acked.contiguous() < s.write || s.finish && !s.finAcked
}

// WriteCapacity reports how many bytes Write can currently buffer on id.
func (c *Conn) WriteCapacity(id uint64) int {
	s := c.streamFor(id)
	if c.close.state != Active || s == nil || !c.canWrite(id) || s.finish || s.sendReset != resetNone {
		return 0
	}
	return s.writeCapacity()
}

func (s *stream) writeCapacity() int {
	return int(min(uint64(len(s.out))-(s.write-s.acked.contiguous()), maxOffset-s.write))
}

func ringWrite(ring []byte, offset uint64, data []byte) {
	start := offset % uint64(len(ring))
	n := copy(ring[start:], data)
	copy(ring, data[n:])
}

func ringRead(dst, ring []byte, offset uint64) {
	start := offset % uint64(len(ring))
	n := copy(dst, ring[start:])
	copy(dst[n:], ring)
}

func (c *Conn) Write(id uint64, p []byte, fin bool) (int, error) {
	s := c.streamFor(id)
	if c.close.state != Active || s == nil || !c.canWrite(id) || s.finish || s.sendReset != resetNone || len(p) > s.writeCapacity() {
		return 0, ErrStream
	}
	n := len(p)
	ringWrite(s.out, s.write, p)
	s.write += uint64(n)
	s.finish = fin
	return n, nil
}

// Read reads available contiguous data and reports whether the peer's FIN has
// been read. After a peer reset it returns (0, false). Use StreamReset to
// receive the application error code and acknowledge the reset locally.
func (c *Conn) Read(id uint64, p []byte) (int, bool) {
	s := c.streamFor(id)
	if c.close.state != Active || s == nil || !c.canRead(id) || s.recvReset || s.stopSending != resetNone {
		return 0, false
	}
	end := s.recv.contiguous()
	n := int(min(uint64(len(p)), end-s.read))
	ringRead(p[:n], s.in, s.read)
	s.read += uint64(n)
	if n > 0 {
		c.consumeData(uint64(n))
		c.refreshStreamLimit(s)
	}
	fin := s.finReceived && s.read == s.final
	if fin {
		s.finRead = true
		c.retireStream(s)
	}
	return n, fin
}

func (c *Conn) consumeData(n uint64) {
	c.consumed += n
	c.refreshDataLimit()
}

func longHeader(b []byte) (int, []byte, []byte, bool) {
	if len(b) < 7 || !supportsVersion(binary.BigEndian.Uint32(b[1:5]), true) {
		return 0, nil, nil, false
	}
	off, dst, src, ok := longHeaderIDs(b)
	if !ok || len(dst) > 20 || len(src) > 20 {
		return 0, nil, nil, false
	}
	return off, dst, src, true
}

// longHeaderIDs parses the version-independent portion of a long header.
func longHeaderIDs(b []byte) (int, []byte, []byte, bool) {
	if len(b) < 7 {
		return 0, nil, nil, false
	}
	r := reader{b: b[5:]}
	n := r.take(1)[0]
	dst := r.take(uint64(n))
	p := r.take(1)
	if p == nil {
		return 0, nil, nil, false
	}
	src := r.take(uint64(p[0]))
	return len(b) - len(r.b), dst, src, !r.bad
}

// Close releases the TLS handshake driver, including on an abandoned handshake.
func (c *Conn) Close() error {
	c.close.state = Closed
	c.versions.restartConfig = nil
	c.deferred = nil
	if c.tls != nil {
		return c.tls.Close()
	}
	return nil
}

// Pending reports whether this connection has outstanding send work.
func (c *Conn) Pending() bool {
	if c.close.state != Active {
		return c.close.state == Closing && c.close.pending != 0
	}

	if len(c.path.responses) != 0 || c.peerCIDs.queuedRetirements != 0 || c.datagramOut.count != 0 {
		return true
	}
	if c.inFlight != 0 || c.pmtuReady() || c.keyUpdatePing || c.handshakeDone || c.spaces[2].tx.aead != nil && c.clientCIDs.pending != 0 || c.advertiseData || c.advertiseBidi || c.advertiseBlocked || c.advertiseUni || c.advertiseUniBlocked {
		return true
	}
	for i := range c.spaces {
		s := &c.spaces[i]
		if !s.discarded && (s.ack || s.ackCount != 0 || s.retries != 0 || s.hasPendingCrypto()) {
			return true
		}
	}
	for i := range c.streams {
		s := &c.streams[i]
		if s.opened && (s.advertiseLimit || s.sendReset == resetQueued || s.stopSending == resetQueued ||
			s.sendReset == resetNone && (s.sent < s.write || s.finish && !s.finSent)) {
			return true
		}
	}
	return false
}

func (c *Conn) setTime(now Time) {
	if s := c.senderStats; s != nil && c.close.state == Active {
		s.limited[s.reason] += max(0, now-c.now)
	}
	c.now = now
	if !c.started {
		c.started = true
		c.antiDeadlockStart = now
		c.resetIdle()
	}
	if c.server && c.confirmed && c.early.aead != nil && now >= c.earlyUntil {
		c.early = packetKey{}
	}
	s := &c.spaces[2]
	if s.rxOld.aead != nil && now >= s.oldKeyUntil {
		s.rxOld = packetKey{}
	}
}
func (c *Conn) resetIdle() {
	rtt, rttvar := c.srtt, c.rttvar
	if rtt == 0 {
		rtt, rttvar = initialRTT, initialRTT/2
	}
	c.idleAt = c.now + max(c.idlePeriod, 3*(rtt+max(4*rttvar, 1e6)+c.maxAckDelay))
}

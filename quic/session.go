package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
)

// SessionInfo reports the negotiated TLS session and whether the client
// transmitted or the server authenticated a 0-RTT packet.
type SessionInfo struct {
	Resumed, EarlyData bool
	CipherSuite        uint16
}

func (c *Conn) SessionInfo() SessionInfo {
	return c.session
}

// EarlyReady reports whether a client can queue replay-safe work before Ready.
func (c *Conn) EarlyReady() bool {
	return !c.server && !c.ready && c.early.aead != nil && c.close.state == Active
}

// AcceptingEarlyData reports whether the server can read authenticated 0-RTT
// before Ready. Writes can be queued on open streams and use application keys
// as soon as they are available.
func (c *Conn) AcceptingEarlyData() bool {
	return c.server && !c.ready && c.early.aead != nil && c.close.state == Active
}

// EarlyDataAccepted reports whether the server accepted the client's 0-RTT offer.
func (c *Conn) EarlyDataAccepted() bool { return c.earlyAccepted }

// StreamReceivedEarlyData reports whether an open stream received 0-RTT
// STREAM data or FIN, including after the handshake completes.
func (c *Conn) StreamReceivedEarlyData(id uint64) bool {
	s := c.streamFor(id)
	return s != nil && s.receivedEarly
}

// SessionSettings records server application settings in authenticated ticket
// data and checks whether those settings are still supported on resumption.
type SessionSettings interface {
	TicketSettings(protocol string) []byte
	PermitsEarlyData(protocol string, extra [][]byte) bool
}

var sessionPrefix = []byte("quic-v1 transport limits\x00")

type sessionLimits struct {
	data, stream, bidi uint64
}

func (l sessionLimits) encode() []byte {
	p := append([]byte(nil), sessionPrefix...)
	p = binary.BigEndian.AppendUint64(p, l.data)
	p = binary.BigEndian.AppendUint64(p, l.stream)
	return binary.BigEndian.AppendUint64(p, l.bidi)
}

func storedLimits(s *tls.SessionState) (sessionLimits, bool) {
	for _, extra := range s.Extra {
		values, found := bytes.CutPrefix(extra, sessionPrefix)
		if found && len(values) == 24 {
			return sessionLimits{binary.BigEndian.Uint64(values), binary.BigEndian.Uint64(values[8:]), binary.BigEndian.Uint64(values[16:])}, true
		}
	}
	return sessionLimits{}, false
}

func (l sessionLimits) permits(old sessionLimits) bool {
	return l.data >= old.data && l.stream >= old.stream && l.bidi >= old.bidi
}

func (c *Conn) resumeSession(s *tls.SessionState) earlyDataTicketID {
	if !c.allowEarly || !s.EarlyData {
		s.EarlyData = false
		return earlyDataTicketID{}
	}
	l, ok := storedLimits(s)
	if !ok {
		s.EarlyData = false
		return earlyDataTicketID{}
	}
	if c.server {
		var id earlyDataTicketID
		if c.localLimits().permits(l) &&
			(c.sessionSettings == nil || c.sessionSettings.PermitsEarlyData(c.tls.ConnectionState().NegotiatedProtocol, s.Extra)) {
			id = c.earlyReplay.reserve(s)
		}
		s.EarlyData = id.serial != 0
		return id
	}
	c.earlyLimits = l
	c.peerData, c.peerStream, c.peerBidi = l.data, l.stream, l.bidi
	return earlyDataTicketID{}
}

func (c *Conn) localLimits() sessionLimits {
	return sessionLimits{c.connWindow, c.streamWindow, c.localBidi}
}

func (c *Conn) remoteLimits() sessionLimits {
	return sessionLimits{c.peerData, c.peerStream, c.peerBidi}
}

func (c *Conn) discardEarly() {
	c.early = packetKey{}
	c.earlyRejected = true
	c.session.EarlyData = false
	c.rewindEarly()
}

func (c *Conn) rewindEarly() {
	s := &c.spaces[2]
	for _, p := range s.sent[:s.active] {
		c.inFlight -= p.size
	}
	s.earlyStreams = nil
	s.active, s.retries = 0, 0
	s.historyFloor = s.next
	s.reordering = reorderingThresholds{}
	c.undo.event = 0
	c.dataSent = 0
	for i := range c.streams {
		c.streams[i].sent = 0
		c.streams[i].finSent = false
	}
}

// Version 1 tickets predate the version marker. Only v2 tickets carry it.
var v2Ticket = []byte("quic-v2 session ticket\x00")

func (c *Conn) ticketExtra() [][]byte {
	extra := [][]byte{c.localLimits().encode()}
	if c.Version() == Version2 {
		extra = append(extra, bytes.Clone(v2Ticket))
	}
	if c.sessionSettings != nil {
		if settings := c.sessionSettings.TicketSettings(c.protocol); len(settings) != 0 {
			extra = append(extra, settings)
		}
	}
	if c.earlyReplay != nil {
		extra = append(extra, c.earlyReplay.issue())
	}
	return extra
}

type versionedSessionCache struct {
	tls.ClientSessionCache
	conn *Conn
}

func (s versionedSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	if s.conn.versions.original == Version2 {
		key = "quic-v2\x00" + key
	}
	return s.ClientSessionCache.Get(key)
}

func (s versionedSessionCache) Put(key string, state *tls.ClientSessionState) {
	version := s.conn.Version()
	if state == nil {
		// TLS uses nil to invalidate the ticket it looked up.
		version = s.conn.versions.original
	}
	if version == Version2 {
		key = "quic-v2\x00" + key
	}
	s.ClientSessionCache.Put(key, state)
}

func (c *Conn) configureVersionedSessions(cfg *tls.Config) {
	if !c.server {
		if cfg.ClientSessionCache != nil && c.versions.enabled {
			cfg.ClientSessionCache = versionedSessionCache{cfg.ClientSessionCache, c}
		}
		return
	}
	unwrap := cfg.UnwrapSession
	if unwrap == nil {
		unwrap = cfg.DecryptTicket
	}
	cfg.UnwrapSession = func(identity []byte, state tls.ConnectionState) (*tls.SessionState, error) {
		ticket, err := unwrap(identity, state)
		if err != nil || ticket == nil {
			return ticket, err
		}
		version := Version1
		for _, extra := range ticket.Extra {
			if bytes.Equal(extra, v2Ticket) {
				version = Version2
				break
			}
		}
		if version != c.versions.original {
			return nil, nil
		}
		return ticket, nil
	}
}

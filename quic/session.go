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

func (c *Conn) resumeSession(s *tls.SessionState) {
	if !c.allowEarly || !s.EarlyData {
		s.EarlyData = false
		return
	}
	l, ok := storedLimits(s)
	if !ok {
		s.EarlyData = false
		return
	}
	if c.server {
		s.EarlyData = c.localLimits().permits(l)
		return
	}
	c.earlyLimits = l
	c.peerData, c.peerStream, c.peerBidi = l.data, l.stream, l.bidi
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
	s.active, s.retries = 0, 0
	s.historyFloor = s.next
	c.dataSent = 0
	for i := range c.streams {
		c.streams[i].sent = 0
		c.streams[i].finSent = false
	}
}

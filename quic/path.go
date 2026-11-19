package quic

import (
	"encoding/binary"
	"io"
	"net/netip"
)

type pathChallenge struct {
	token  uint64
	padded bool
}

type pathState struct {
	peer, previous, source netip.AddrPort
	random                 io.Reader
	received               int
	nonProbing             bool
	challenges             [3]pathChallenge
	sentChallenges         int
	challengeAt, expires   Time
	probing                bool
	response               uint64
	responseAddr           netip.AddrPort
	responseBudget         int
	respond                bool
	recoveryPN             uint64
}

// PathValidated reports whether the current peer path has been fully validated.
func (c *Conn) PathValidated() bool { return c.validated && !c.path.probing }

func (c *Conn) changePeer() {
	p := &c.path
	if c.validated && !p.probing {
		p.previous = p.peer
	}
	c.resetPathRecovery(p.peer, p.source)
	p.peer = p.source
	c.startPathValidation()
	c.validated = false
	c.receivedBytes, c.sentBytes = p.received, 0
}

func (c *Conn) startPathValidation() {
	p := &c.path
	p.probing, p.sentChallenges = true, 0
	p.challengeAt = c.now
	p.expires = c.now + 3*c.pathProbePeriod()
}

func (c *Conn) pathProbePeriod() Time {
	return max(c.ptoPeriod(2), 1e9)
}

func (c *Conn) resetPathRecovery(old, peer netip.AddrPort) {
	if old.Addr() == peer.Addr() {
		return
	}
	c.resetPMTU()
	c.undo.event = 0
	c.cwnd, c.ssthresh = initialCwnd(c.MaxUDPPayloadSize()), 1<<30
	c.recoveryStart, c.cubicEpoch = c.now, -1
	c.srtt, c.rttvar, c.latestRTT, c.minRTT = 0, 0, 0, 0
	c.pacing, c.pacingBlocked = pacer{}, false
	c.renoWindow, c.cubicMax, c.cubicPrior, c.cubicCredit = 0, 0, 0, 0
	c.path.recoveryPN = c.spaces[2].next
	c.spaces[2].persistentEnd = c.path.recoveryPN
	c.spaces[2].reordering = reorderingThresholds{}
	c.ptoCount, c.probes = 0, [3]uint8{}
}

func (c *Conn) pathTimeout() Time {
	p := &c.path
	if c.close.state == Active && p.probing {
		return min(p.challengeAt, p.expires)
	}
	return Never
}

func (c *Conn) handlePathTimeout() {
	p := &c.path
	if c.now < c.pathTimeout() {
		return
	}
	if c.now >= p.expires {
		p.probing = false
		if p.previous.IsValid() {
			c.resetPathRecovery(p.peer, p.previous)
			p.peer, c.validated = p.previous, true
		}
		p.previous = netip.AddrPort{}
		return
	}
	if c.spaces[2].active == len(c.spaces[2].sent) ||
		!c.validated && 3*c.receivedBytes-c.sentBytes < c.pathPacketOverhead() {
		p.challengeAt = c.now + c.pathProbePeriod()
	}
}

func (c *Conn) pathPacketOverhead() int { return 1 + c.remoteLen + 4 + 9 + 16 }

func (c *Conn) receiveChallenge(data []byte) {
	if len(data) != 8 {
		return
	}
	p := &c.path
	p.response, p.responseAddr = binary.BigEndian.Uint64(data), p.source
	p.responseBudget, p.respond = 3*p.received, true
}

func (c *Conn) receivePathResponse(data []byte) {
	p := &c.path
	if len(data) != 8 || !p.probing {
		return
	}
	token := binary.BigEndian.Uint64(data)
	for _, challenge := range p.challenges[:p.sentChallenges] {
		if token != challenge.token {
			continue
		}
		c.validated = true
		if challenge.padded {
			p.probing = false
			p.previous = netip.AddrPort{}
		} else {
			// An unpadded challenge establishes reachability. Verify that the
			// path carries a full-sized datagram once amplification permits it.
			c.startPathValidation()
		}
		return
	}
}

func (c *Conn) sendPath(out *Datagram) bool {
	p := &c.path
	if !p.probing && !p.respond || c.close.state != Active || !c.ready || c.spaces[2].active == len(c.spaces[2].sent) {
		return false
	}
	kind, token, addr := byte(0), uint64(0), p.peer
	budget := cap(out.Data)
	if c.server && !c.validated {
		budget = min(budget, 3*c.receivedBytes-c.sentBytes)
	}
	if p.probing && c.now >= p.challengeAt && budget >= c.pathPacketOverhead() {
		var random [8]byte
		if _, err := io.ReadFull(p.random, random[:]); err != nil {
			c.err = err
			c.startClose(1, false, "")
			return false
		}
		kind, token = 0x1a, binary.BigEndian.Uint64(random[:])
	} else if p.respond {
		kind, token, addr = 0x1b, p.response, p.responseAddr
		if c.server && addr != p.peer {
			budget = min(cap(out.Data), p.responseBudget)
		}
	}
	if kind == 0 || budget < c.pathPacketOverhead() {
		return false
	}
	// ACK is a non-probing frame. Keep validation on other paths probing-only.
	n := c.sendPacket(2, out.Data[:0:min(budget, minInitialSize)], false, kind, token, addr != p.peer, 0)
	if n == 0 {
		return false
	}
	if kind == 0x1a {
		p.challenges[p.sentChallenges] = pathChallenge{token, n >= minInitialSize}
		p.sentChallenges++
		p.challengeAt = Never
		if p.sentChallenges < len(p.challenges) {
			p.challengeAt = c.now + c.pathProbePeriod()
		}
	} else {
		p.respond = false
	}
	out.Data, out.pathAddr = out.Data[:n], addr
	if addr == p.peer {
		c.sentBytes += n
	}
	return true
}

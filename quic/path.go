package quic

import (
	"encoding/binary"
	"io"
	"net/netip"
)

type pathState struct {
	peer, previous, source netip.AddrPort
	random                 io.Reader
	received               int
	nonProbing             bool
	challenge              uint64
	challengeAt            Time
	challenges             int
	probing, padded        bool
	response               uint64
	responseAddr           netip.AddrPort
	responseBudget         int
	respond                bool
	recoveryPN             uint64
}

func (c *Conn) changePeer() error {
	p := &c.path
	var token [8]byte
	if _, err := io.ReadFull(p.random, token[:]); err != nil {
		return err
	}
	if c.validated {
		p.previous = p.peer
	}
	c.resetPathRecovery(p.peer, p.source)
	p.peer = p.source
	p.challenge, p.challengeAt = binary.BigEndian.Uint64(token[:]), c.now
	p.probing, p.padded, p.challenges = true, false, 0
	c.validated = false
	c.receivedBytes, c.sentBytes = p.received, 0
	return nil
}

func (c *Conn) resetPathRecovery(old, peer netip.AddrPort) {
	if old.Addr() == peer.Addr() {
		return
	}
	c.resetPMTU()
	c.cwnd, c.ssthresh = initialCwnd(c.MaxUDPPayloadSize()), 1<<30
	c.recoveryStart, c.cubicEpoch = c.now, -1
	c.srtt, c.rttvar, c.latestRTT, c.minRTT = 0, 0, 0, 0
	c.renoWindow, c.cubicMax, c.cubicPrior, c.cubicCredit = 0, 0, 0, 0
	c.path.recoveryPN = c.spaces[2].next
	c.ptoCount, c.probe = 0, 0
}

func (c *Conn) pathTimeout() Time {
	p := &c.path
	if c.close.state == Active && p.probing && p.challenges != 0 {
		return p.challengeAt
	}
	return Never
}

func (c *Conn) handlePathTimeout() {
	p := &c.path
	if c.now < c.pathTimeout() || p.challenges < 3 {
		return
	}
	p.probing = false
	if !c.validated && p.previous.IsValid() {
		c.resetPathRecovery(p.peer, p.previous)
		p.peer, c.validated = p.previous, true
	}
	p.previous = netip.AddrPort{}
}

func (c *Conn) receiveChallenge(data []byte) {
	if len(data) != 8 {
		return
	}
	p := &c.path
	p.response, p.responseAddr = binary.BigEndian.Uint64(data), p.source
	p.responseBudget, p.respond = 3*p.received, true
}

func (c *Conn) receivePathResponse(data []byte) error {
	p := &c.path
	if len(data) != 8 || !p.probing || p.challenges == 0 || p.source != p.peer ||
		binary.BigEndian.Uint64(data) != p.challenge {
		return nil
	}
	c.validated = true
	p.previous = netip.AddrPort{}
	p.probing = !p.padded
	if p.probing {
		// A small challenge can establish reachability, but validate that the
		// path also carries a full-sized datagram once amplification permits it.
		var token [8]byte
		if _, err := io.ReadFull(p.random, token[:]); err != nil {
			return err
		}
		p.challenge, p.challengeAt, p.challenges = binary.BigEndian.Uint64(token[:]), c.now, 0
	}
	return nil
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
	if p.probing && c.now >= p.challengeAt && budget >= 1+c.remoteLen+4+9+16 {
		kind, token = 0x1a, p.challenge
	} else if p.respond {
		kind, token, addr = 0x1b, p.response, p.responseAddr
		if c.server && addr != p.peer {
			budget = min(cap(out.Data), p.responseBudget)
		}
	}
	if kind == 0 || budget < 1+c.remoteLen+4+9+16 {
		return false
	}
	n := c.sendPacket(2, out.Data[:0:min(budget, minInitialSize)], false, kind, token)
	if n == 0 {
		return false
	}
	if kind == 0x1a {
		p.padded = n >= minInitialSize
		p.challenges++
		p.challengeAt = c.now + max(c.ptoPeriod(2), 1e9)
	} else {
		p.respond = false
	}
	out.Data, out.pathAddr = out.Data[:n], addr
	if addr == p.peer {
		c.sentBytes += n
	}
	return true
}

package quic

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

// ErrPathValidation is reported by Conn.Err when path validation fails without a usable fallback.
var ErrPathValidation = errors.New("quic: path validation failed")

type pathChallenge struct {
	token  uint64
	padded bool
}

const (
	pathChallengeType = 0x1a
	pathResponseType  = 0x1b
	pathFrameLen      = 9
)

type pathResponse struct {
	addr   netip.AddrPort
	token  uint64
	budget int // Amplification credit from the datagram, stored on its first response.
}

type previousPath struct {
	addr            netip.AddrPort
	token           uint64
	expires         Time
	sent, validated bool
}

type pathState struct {
	peer, source         netip.AddrPort
	previous             previousPath
	random               io.Reader
	received             int
	nonProbing           bool
	challengeFrame       [pathFrameLen]byte
	challenges           [3]pathChallenge
	sentChallenges       int
	challengeAt, expires Time
	probing              bool
	responses            []pathResponse
	inlineResponses      [8]pathResponse
	recoveryPN           uint64
}

// PathValidated reports whether the current peer path has been fully validated.
func (c *Conn) PathValidated() bool { return c.validated && !c.path.probing }

func (c *Conn) changePeer() {
	p := &c.path
	old, wasValidated := p.peer, c.PathValidated()
	c.resetPathRecovery(old, p.source)
	p.peer = p.source
	c.receivedBytes, c.sentBytes = p.received, 0
	if p.peer == p.previous.addr {
		// A non-probing packet can move the connection back to the old path
		// before the new path's validation expires.
		c.validated = p.previous.validated
		p.previous = previousPath{}
		if c.validated {
			p.probing = false
			return
		}
	}
	c.startPathValidation()
	if wasValidated {
		p.previous = previousPath{addr: old, expires: p.expires}
	}
	c.validated = false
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
		t := min(p.challengeAt, p.expires)
		if p.previous.addr.IsValid() && !p.previous.validated {
			t = min(t, p.previous.expires)
		}
		return t
	}
	return Never
}

func (c *Conn) handlePathTimeout() {
	p := &c.path
	if c.now < c.pathTimeout() {
		return
	}
	if p.previous.addr.IsValid() && !p.previous.validated && c.now >= p.previous.expires {
		p.previous = previousPath{}
	}
	if c.now >= p.expires {
		p.probing = false
		previous := p.previous
		p.previous = previousPath{}
		c.validated = previous.validated
		if !c.validated {
			c.err = ErrPathValidation
			c.Close()
			return
		}
		c.resetPathRecovery(p.peer, previous.addr)
		p.peer = previous.addr
		return
	}
	if c.now >= p.challengeAt && (c.spaces[2].active == len(c.spaces[2].sent) ||
		c.amplificationBlocked(c.pathPacketOverhead())) {
		p.challengeAt = c.now + c.pathProbePeriod()
	}
}

func (c *Conn) pathPacketOverhead() int { return 1 + c.remoteLen + 4 + pathFrameLen + 16 }

func (c *Conn) receiveChallenge(data []byte, first bool) {
	if len(data) != 8 {
		return
	}
	p := &c.path
	if len(p.responses) == 0 {
		p.responses = p.inlineResponses[:0]
	}
	response := pathResponse{addr: p.source, token: binary.BigEndian.Uint64(data)}
	if first {
		response.budget = 3 * p.received
	}
	p.responses = append(p.responses, response)
}

func (c *Conn) receivePathResponse(data []byte) {
	p := &c.path
	if len(data) != 8 || !p.probing {
		return
	}
	token := binary.BigEndian.Uint64(data)
	if prev := &p.previous; prev.sent && c.now < prev.expires && token == prev.token {
		prev.validated = true
		return
	}
	for _, challenge := range p.challenges[:p.sentChallenges] {
		if token != challenge.token {
			continue
		}
		c.validated = true
		if challenge.padded {
			p.probing = false
			p.previous = previousPath{}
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
	if !p.probing && len(p.responses) == 0 || c.close.state != Active || !c.ready || c.spaces[2].active == len(c.spaces[2].sent) {
		return false
	}
	if len(p.responses) != 0 && c.sendPathResponses(out) {
		return true
	}
	if c.close.state != Active || !p.probing {
		return false
	}
	// Probe the formerly validated path first, using its own amplification
	// status and a probing-only packet so it cannot redirect the peer.
	if prev := &p.previous; prev.addr.IsValid() && !prev.sent && c.now < prev.expires && cap(out.Data) >= minInitialSize {
		if cid := c.probingPeerCID(prev.addr); cid != nil {
			token, n := c.sendPathChallenge(out, prev.addr, minInitialSize, cid)
			if n != 0 {
				prev.token, prev.sent = token, true
			}
			return n != 0
		}
	}
	budget := min(cap(out.Data), minInitialSize)
	if c.server && !c.validated {
		budget = min(budget, 3*c.receivedBytes-c.sentBytes)
	}
	if c.now < p.challengeAt || budget < c.pathPacketOverhead() {
		return false
	}
	token, n := c.sendPathChallenge(out, p.peer, budget, nil)
	if n == 0 {
		return false
	}
	p.challenges[p.sentChallenges] = pathChallenge{token, n >= minInitialSize}
	p.sentChallenges++
	p.challengeAt = Never
	if p.sentChallenges < len(p.challenges) {
		p.challengeAt = c.now + c.pathProbePeriod()
	}
	c.sentBytes += n
	return true
}

func (c *Conn) sendPathChallenge(out *Datagram, addr netip.AddrPort, budget int, cid *peerCID) (uint64, int) {
	p := &c.path
	frame := &p.challengeFrame
	frame[0] = pathChallengeType
	if _, err := io.ReadFull(p.random, frame[1:]); err != nil {
		c.err = err
		c.startClose(uint64(errInternal), 0, false, "")
		return 0, 0
	}
	n := c.sendPacketWithCID(2, out.Data[:0:budget], false, frame[:], cid != nil, 0, cid)
	if n != 0 {
		out.Data, out.pathAddr = out.Data[:n], addr
		if cid != nil {
			cid.recordSend(addr)
		}
	}
	return binary.BigEndian.Uint64(frame[1:]), n
}

// A peer that chose a zero-length CID uses it on every path. A non-nil
// pointer still tells the sender to keep the probe off the active path.
func (c *Conn) probingPeerCID(addr netip.AddrPort) *peerCID {
	if c.remoteLen == 0 {
		return &c.peerCIDs.active[0]
	}
	return c.peerCIDs.alternatePathCID(addr)
}

func (c *Conn) sendPathResponses(out *Datagram) bool {
	p := &c.path
	var cid *peerCID
	for len(p.responses) != 0 && p.responses[0].addr != p.peer {
		cid = c.probingPeerCID(p.responses[0].addr)
		if cid != nil {
			break
		}
		// There is no CID we can use to answer on this path.
		p.responses = p.responses[1:]
	}
	if len(p.responses) == 0 {
		p.responses = nil
		return false
	}
	first := p.responses[0]
	offPath := cid != nil
	budget := min(cap(out.Data), minInitialSize)
	if c.server {
		if offPath {
			budget = min(budget, first.budget)
		} else if !c.validated {
			budget = min(budget, 3*c.receivedBytes-c.sentBytes)
		}
	}
	overhead := c.pathPacketOverhead()
	if cid != nil {
		overhead += int(cid.length) - c.remoteLen
	}
	space := budget - overhead + pathFrameLen
	if space < pathFrameLen {
		return false
	}
	var frames [minInitialSize]byte
	data := frames[:0]
	count := 0
	// Challenges in one datagram share its amplification credit.
	for _, response := range p.responses {
		if count != 0 && (response.budget != 0 || response.addr != first.addr) || len(data)+pathFrameLen > space {
			break
		}
		data = binary.BigEndian.AppendUint64(append(data, pathResponseType), response.token)
		count++
	}
	// ACK is a non-probing frame. Keep responses on other paths probing-only.
	n := c.sendPacketWithCID(2, out.Data[:0:budget], false, data, offPath, 0, cid)
	if n == 0 {
		return false
	}
	clear(p.responses[:count])
	p.responses = p.responses[count:]
	if len(p.responses) == 0 {
		p.responses = nil
	} else if p.responses[0].addr == first.addr && p.responses[0].budget == 0 {
		p.responses[0].budget = max(0, first.budget-n)
	}
	out.Data, out.pathAddr = out.Data[:n], first.addr
	if cid != nil {
		cid.recordSend(first.addr)
	} else {
		c.sentBytes += n
	}
	return true
}

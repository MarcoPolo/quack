package quic

type pmtuState uint8

const (
	pmtuBase pmtuState = iota
	pmtuSearching
	pmtuComplete
	pmtuError
	maxPMTUProbes       = 3
	pmtuSearchStep      = 8 // bytes between candidate sizes after the ceiling fails
	pmtuRaiseTimer Time = 600e9
)

type pathMTU struct {
	state                            pmtuState
	size, route, upper, target       int
	attempts, largeLosses, largePTOs int
	next                             Time
	// The packet number plus one is zero when no probe is outstanding.
	probe, lastLargeACK uint64
}

func (c *Conn) pmtuCeiling() int {
	return min(c.udpPayload, c.peerPayload, c.mtu.route)
}

// SetPathUDPPayloadLimit supplies a UDP payload ceiling for the current path.
// Zero removes the supplied ceiling. QUIC requires at least 1200 bytes.
func (c *Conn) SetPathUDPPayloadLimit(limit int) error {
	if limit != 0 && limit < minInitialSize {
		return ErrProtocol
	}
	limit = pathPayloadLimit(limit)
	if limit != c.mtu.route {
		oldCeiling := c.pmtuCeiling()
		c.mtu.route = limit
		if oldCeiling == c.pmtuCeiling() {
			return nil
		}
		if c.mtu.probe != 0 {
			c.expirePMTUProbe()
		}
		if c.mtu.size > limit {
			c.resetPMTU()
		} else if c.mtu.state == pmtuComplete || c.mtu.state == pmtuSearching {
			c.beginPMTUSearch()
		}
	}
	return nil
}

func pathPayloadLimit(limit int) int {
	if limit == 0 {
		return MaxDatagramSize
	}
	return limit
}

// PLPMTU reports the current outgoing UDP payload size.
func (c *Conn) PLPMTU() int { return c.MaxUDPPayloadSize() }

func (c *Conn) changePMTU(size int) {
	if size == c.mtu.size {
		return
	}
	c.mtu.size = size
	// Keep the byte window and restart CUBIC's packet-size-dependent epoch.
	c.undo.event = 0
	c.cwnd = max(c.cwnd, 2*size)
	c.cubicEpoch = -1
	c.cubicMax, c.cubicPrior, c.cubicCredit = 0, 0, 0
}

func (c *Conn) resetPMTU() {
	if c.mtu.probe != 0 {
		c.expirePMTUProbe()
	}
	c.changePMTU(minInitialSize)
	c.mtu.state = pmtuBase
	c.mtu.target, c.mtu.attempts, c.mtu.next = minInitialSize, 0, 0
	c.mtu.largeLosses, c.mtu.largePTOs = 0, 0
	c.mtu.lastLargeACK = c.spaces[2].next
}

func (c *Conn) beginPMTUSearch() {
	m := &c.mtu
	m.state, m.upper, m.attempts, m.next = pmtuSearching, c.pmtuCeiling(), 0, 0
	c.selectPMTU(m.upper)
}

func (c *Conn) selectPMTU(target int) {
	m := &c.mtu
	if target <= m.size {
		m.state, m.target, m.next = pmtuComplete, 0, c.now+pmtuRaiseTimer
	} else {
		m.target = target
	}
}

func (c *Conn) bisectPMTU() {
	m := &c.mtu
	// Look for the highest working multiple of pmtuSearchStep. The
	// ceiling itself is always probed exactly by beginPMTUSearch.
	lower, upper := m.size/pmtuSearchStep, m.upper/pmtuSearchStep
	c.selectPMTU((lower + (upper-lower+1)/2) * pmtuSearchStep)
}

func (c *Conn) pmtuACK(p *sentPacket) {
	m := &c.mtu
	if p.body.kind != pmtuPing {
		if c.largePMTUPacket(p) {
			m.lastLargeACK = max(m.lastLargeACK, p.pn+1)
			m.largeLosses, m.largePTOs = 0, 0
		}
		return
	}
	if m.probe != p.pn+1 {
		return
	}
	m.probe, m.next = 0, 0
	if p.size != m.target || p.size > c.pmtuCeiling() {
		return
	}
	c.changePMTU(p.size)
	m.lastLargeACK = max(m.lastLargeACK, p.pn+1)
	m.largeLosses, m.largePTOs = 0, 0
	if m.state == pmtuBase || m.state == pmtuError {
		c.beginPMTUSearch()
		return
	}
	m.attempts, m.next = 0, 0
	c.bisectPMTU()
}

func (c *Conn) pmtuFailed(p *sentPacket) {
	m := &c.mtu
	if m.probe != p.pn+1 {
		return
	}
	m.probe, m.next = 0, 0
	if p.size != m.target {
		return
	}
	if m.attempts < maxPMTUProbes {
		return
	}
	m.attempts = 0
	if m.state == pmtuBase || m.state == pmtuError {
		m.state, m.next = pmtuError, c.now+pmtuRaiseTimer
		return
	}
	m.upper = p.size - 1
	c.bisectPMTU()
}

func (c *Conn) expirePMTUProbe() {
	s := &c.spaces[2]
	for i := range s.sent[:s.active] {
		p := &s.sent[i]
		if p.body.kind == pmtuPing && p.pn+1 == c.mtu.probe {
			c.pmtuFailed(p)
			c.inFlight -= p.size
			p.size = 0
			break
		}
	}
	s.compactSent()
}

func (c *Conn) pmtuTimeout() Time {
	if !c.confirmed || c.mtu.size == 0 || c.close.state != Active {
		return Never
	}
	if c.mtu.next == 0 {
		return Never
	}
	return c.mtu.next
}

func (c *Conn) handlePMTUTimeout() {
	if c.now < c.pmtuTimeout() {
		return
	}
	if c.mtu.probe != 0 {
		c.expirePMTUProbe()
	}
	switch c.mtu.state {
	case pmtuComplete:
		if c.now >= c.mtu.next {
			c.beginPMTUSearch()
		}
	case pmtuError:
		if c.now >= c.mtu.next {
			c.mtu.next = 0
		}
	}
}

const pmtuPing = 0xff // internal segment marker, encoded as PING plus PADDING

// ReportTooLarge reports synchronous local EMSGSIZE for this send entry.
func (d Datagram) ReportTooLarge() {
	if c := d.probeOwner; c != nil && c.mtu.probe == d.probeNumber {
		c.expirePMTUProbe()
	}
}

func (c *Conn) pmtuReady() bool {
	m := &c.mtu
	return c.confirmed && c.close.state == Active && m.target != 0 && m.probe == 0 && m.next == 0
}

func (c *Conn) largePMTUPacket(p *sentPacket) bool {
	return p.size > minInitialSize && p.size >= c.mtu.size-32 && c.mtu.size > minInitialSize
}

func (c *Conn) hasLargePMTUPacket() bool {
	s := &c.spaces[2]
	for i := range s.sent[:s.active] {
		p := &s.sent[i]
		if p.body.kind != pmtuPing && c.largePMTUPacket(p) {
			return true
		}
	}
	return false
}

func (c *Conn) hasRecoveryPackets(i int) bool {
	s := &c.spaces[i]
	if i == 2 && c.mtu.probe != 0 {
		return s.active > 1
	}
	return s.active != 0
}

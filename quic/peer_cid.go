package quic

import (
	"crypto/subtle"
	"math/bits"
	"net/netip"
	"slices"
)

const (
	activeConnectionIDLimit        = 2
	defaultActiveConnectionIDLimit = 2
	activeConnectionIDLimitParam   = 0x0e
	newConnectionIDFrame           = 0x18
	retireConnectionIDFrame        = 0x19
	resetTokenLen                  = 16
	minStatelessResetSize          = 5 + resetTokenLen
)

type peerCID struct {
	sequence uint64
	id       [20]byte
	token    [resetTokenLen]byte
	length   uint8
	hasToken bool
	sentTo   [2]netip.AddrPort // The CID's two most recent destinations.
	sentN    uint8
}

func (id peerCID) sameID(other peerCID) bool {
	return id.length == other.length && id.id == other.id
}

func (id peerCID) conflicts(other peerCID) bool {
	return !id.sameID(other) || id.hasToken && other.hasToken && id.token != other.token
}

type peerCIDRetirement struct {
	cid           peerCID
	first, latest uint64 // Packet numbers plus one.
	pending       bool
}

type peerCIDState struct {
	initial peerCID // Sequence zero, also used to validate long-header SCIDs.
	active  [activeConnectionIDLimit]peerCID
	current uint64
	limit   uint64 // The peer's limit on IDs we issue.

	retirePriorTo      uint64
	retired            ranges // Includes queued and acknowledged retirements.
	retirements        [2 * activeConnectionIDLimit]peerCIDRetirement
	nextRetirementSlot int
	queuedRetirements  uint8
}

func (c *Conn) setInitialPeerCID(id []byte) {
	initial := &c.peerCIDs.initial
	initial.length = uint8(copy(initial.id[:], id))
	c.peerCIDs.active[0] = *initial
	c.remoteLen = copy(c.remote[:], id)
	c.gotRemote = true
}

func (c *Conn) peerActiveConnectionIDLimit() uint64 {
	return max(defaultActiveConnectionIDLimit, c.peerCIDs.limit)
}

func (id *peerCID) recordSend(addr netip.AddrPort) {
	if id.sentN != 0 && id.sentTo[0] == addr {
		return
	}
	id.sentTo[1], id.sentTo[0] = id.sentTo[0], addr
	id.sentN = min(id.sentN+1, uint8(len(id.sentTo)))
}

// alternatePathCID finds an ID already used only for addr, or a fresh ID.
func (p *peerCIDState) alternatePathCID(addr netip.AddrPort) *peerCID {
	var unused *peerCID
	for i := range p.active {
		cid := &p.active[i]
		if cid.length == 0 || cid.sequence == p.current {
			continue
		}
		if cid.sentN == 1 && cid.sentTo[0] == addr {
			return cid
		}
		if cid.sentN == 0 {
			unused = cid
		}
	}
	return unused
}

func (p *peerCIDState) recordSends(out []Datagram, peer netip.AddrPort) {
	for i := range p.active {
		cid := &p.active[i]
		if cid.sequence != p.current {
			continue
		}
		for i := range out {
			// Alternate-path packets record their own CID at send time.
			if addr := out[i].pathAddr; !addr.IsValid() || addr == peer {
				cid.recordSend(peer)
			}
		}
		return
	}
}

func (id *peerCID) matchReset(suffix []byte, source netip.AddrPort) int {
	if !id.hasToken || !slices.Contains(id.sentTo[:id.sentN], source) {
		return 0
	}
	return subtle.ConstantTimeCompare(suffix, id.token[:])
}

func (c *Conn) detectStatelessReset(now Time, data []byte, source netip.AddrPort) bool {
	if c.close.state >= Draining || !c.matchesStatelessReset(data, source) {
		return false
	}
	c.setTime(now)
	c.enterDraining(ErrStatelessReset)
	return true
}

func (c *Conn) matchesStatelessReset(data []byte, source netip.AddrPort) bool {
	if len(data) < minStatelessResetSize {
		return false
	}
	p := &c.peerCIDs
	suffix := data[len(data)-resetTokenLen:]
	match := 0
	for i := range p.active {
		match |= p.active[i].matchReset(suffix, source)
	}
	for i := range p.retirements {
		r := &p.retirements[i]
		// Keep the token eligible until the first RETIRE_CONNECTION_ID is sent.
		if r.pending && r.first == 0 {
			match |= r.cid.matchReset(suffix, source)
		}
	}
	return match != 0
}

func (c *Conn) receiveNewConnectionID(r *reader) error {
	sequence, retirePriorTo := r.v(), r.v()
	length := r.take(1)
	if r.bad || length[0] == 0 || length[0] > 20 || retirePriorTo > sequence {
		return errFrameEncoding
	}
	id, token := r.take(uint64(length[0])), r.take(resetTokenLen)
	if r.bad {
		return errFrameEncoding
	}
	if c.remoteLen == 0 {
		return ErrProtocol
	}
	cid := peerCID{sequence: sequence, length: length[0], token: [resetTokenLen]byte(token), hasToken: true}
	copy(cid.id[:], id)
	return c.addPeerCID(cid, retirePriorTo)
}

func (c *Conn) addPeerCID(cid peerCID, retirePriorTo uint64) error {
	p := &c.peerCIDs
	if cid.sequence == 0 {
		if p.initial.conflicts(cid) {
			return ErrProtocol
		}
		p.initial = cid
	} else if p.initial.sameID(cid) {
		return ErrProtocol
	}
	if cid.sequence < p.retirePriorTo {
		return p.queueRetirement(cid)
	}

	known := false
	for i := range p.active {
		entry := &p.active[i]
		if entry.length == 0 {
			continue
		}
		if entry.sequence == cid.sequence {
			if entry.conflicts(cid) {
				return ErrProtocol
			}
			entry.token, entry.hasToken = cid.token, cid.hasToken
			known = true
		} else if entry.sameID(cid) {
			return ErrProtocol
		}
	}
	if retirePriorTo > p.retirePriorTo {
		for i := range p.active {
			entry := &p.active[i]
			if entry.length != 0 && entry.sequence < retirePriorTo {
				if err := p.queueRetirement(*entry); err != nil {
					return err
				}
				*entry = peerCID{}
			}
		}
		p.retirePriorTo = retirePriorTo
	}
	if !known {
		slot := -1
		for i := range p.active {
			if p.active[i].length == 0 {
				slot = i
				break
			}
		}
		if slot < 0 {
			return errConnectionIDLimit
		}
		p.active[slot] = cid
	}
	if p.current < p.retirePriorTo {
		// Prefer a CID usable on the current path when the peer retires
		// the current one while a previous path is being probed.
		next := p.alternatePathCID(c.path.peer)
		if next == nil {
			for i := range p.active {
				if p.active[i].length != 0 {
					next = &p.active[i]
					break
				}
			}
		}
		p.current = next.sequence
		c.remoteLen = copy(c.remote[:], next.id[:next.length])
	}
	return nil
}

func (p *peerCIDState) queueRetirement(cid peerCID) error {
	if p.retired.contains(cid.sequence) {
		for _, r := range p.retirements {
			if r.cid.length != 0 && r.cid.sequence == cid.sequence && r.cid.conflicts(cid) {
				return ErrProtocol
			}
		}
		return nil
	}
	for n := range p.retirements {
		i := (p.nextRetirementSlot + n) % len(p.retirements)
		if p.retirements[i].pending {
			continue
		}
		if !p.retired.add(cid.sequence, cid.sequence+1) {
			return errConnectionIDLimit
		}
		// Keep the retired CID for duplicate validation until this slot
		// is needed again. Sequence ranges suppress older duplicates.
		p.retirements[i] = peerCIDRetirement{cid: cid, pending: true}
		p.nextRetirementSlot = (i + 1) % len(p.retirements)
		p.queuedRetirements |= 1 << i
		return nil
	}
	return errConnectionIDLimit
}

func (p *peerCIDState) nextRetirement(budget uint64) segment {
	if p.queuedRetirements == 0 || budget < 9 {
		return segment{}
	}
	i := bits.TrailingZeros8(p.queuedRetirements)
	return segment{kind: retireConnectionIDFrame, stream: uint8(i), offset: p.retirements[i].cid.sequence}
}

func (p *peerCIDState) retirementPending(body segment) bool {
	r := &p.retirements[body.stream]
	return r.pending && r.cid.sequence == body.offset
}

func (p *peerCIDState) sentRetirement(slot uint8, pn uint64) {
	r := &p.retirements[slot]
	r.latest = pn + 1
	if r.first == 0 {
		r.first = r.latest
	}
	p.queuedRetirements &^= 1 << slot
}

func (p *peerCIDState) lostRetirement(body segment, pn uint64) {
	if p.retirementPending(body) && p.retirements[body.stream].latest == pn+1 {
		p.queuedRetirements |= 1 << body.stream
	}
}

func (p *peerCIDState) ackRetirement(slot uint8, pn uint64) {
	r := &p.retirements[slot]
	// An ACK may refer to an earlier use of this slot.
	if r.pending && r.first != 0 && r.first <= pn+1 {
		r.pending = false
		p.queuedRetirements &^= 1 << slot
	}
}

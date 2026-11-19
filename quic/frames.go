package quic

import "encoding/binary"

func (c *Conn) frames(i int, data []byte) (bool, error) {
	return c.framesAt(i, data, false, 0)
}

func (c *Conn) framesAt(i int, data []byte, early bool, localSequence uint64) (bool, error) {
	r := reader{b: data}
	eliciting := false
	firstChallenge := true
	for len(r.b) > 0 && !r.bad {
		if r.b[0] == 0 {
			// Initials and PMTU probes can carry long runs of PADDING.
			for len(r.b) >= 8 && binary.LittleEndian.Uint64(r.b) == 0 {
				r.b = r.b[8:]
			}
			for len(r.b) > 0 && r.b[0] == 0 {
				r.b = r.b[1:]
			}
			continue
		}
		typ := r.v()
		if typ != 0 && typ != 0x18 && typ != 0x1a && typ != 0x1b {
			c.path.nonProbing = true
		}
		if early && (typ == 2 || typ == 3 || typ == 6 || typ == 7 || typ == 0x1a || typ == 0x1b || typ == 0x1e) {
			return false, ErrProtocol
		}
		switch {
		case typ == 0:
			continue
		case typ == 2 || typ == 3:
			if err := c.acknowledge(i, &r, typ == 3); err != nil {
				return false, err
			}
			continue
		case typ == 0x1c || typ == 0x1d:
			c.receiveClose(i, typ, &r)
			if r.bad {
				return false, ErrProtocol
			}
			return false, nil
		case typ == 1:
		case typ == 6:
			offset := r.v()
			p := r.take(r.v())
			s := &c.spaces[i]
			end := offset + uint64(len(p))
			if r.bad || end > cryptoLimit || !s.cryptoRanges.add(offset, end) {
				return false, ErrProtocol
			}
			if end > s.cryptoRead {
				start := max(offset, s.cryptoRead)
				copy(s.cryptoIn[start:end], p[start-offset:])
			}
			if until := s.cryptoRanges.contiguous(); until > s.cryptoRead {
				if err := c.tls.HandleData(levels[i], s.cryptoIn[s.cryptoRead:until]); err != nil {
					return false, err
				}
				s.cryptoRead = until
				if err := c.tlsEvents(); err != nil {
					return false, err
				}
			}
		case i != 2:
			return false, ErrProtocol
		case typ >= 8 && typ <= 15:
			id := r.v()
			var offset uint64
			if typ&4 != 0 {
				offset = r.v()
			}
			n := uint64(len(r.b))
			if typ&2 != 0 {
				n = r.v()
			}
			p := r.take(n)
			s := c.streamFor(id)
			end := offset + uint64(len(p))
			if r.bad || id%4 != 0 || end > maxOffset {
				return false, ErrProtocol
			}
			if s == nil {
				if c.retired.contains(id / 4) {
					break
				}
				if !c.server || id/4 >= c.localBidi || end > c.streamWindow {
					return false, ErrProtocol
				}
				s = c.initStream(id)
				if s == nil {
					return false, ErrProtocol
				}
			}
			delta := max(end, s.recvHigh) - s.recvHigh
			if end > s.localLimit || delta > c.localData-c.recvTotal {
				return false, ErrProtocol
			}
			c.recvTotal += delta
			s.recvHigh += delta
			if s.finReceived && (end > s.final || typ&1 != 0 && end != s.final) {
				return false, ErrProtocol
			}
			if typ&1 != 0 {
				if s.recvHigh > end {
					return false, ErrProtocol
				}
				s.finReceived = true
				s.final = end
			}
			if !s.recv.add(offset, end) {
				return false, ErrProtocol
			}
			if end > s.read {
				start := max(offset, s.read)
				ringWrite(s.in, start, p[start-offset:])
			}
		case typ == 0x10:
			c.peerData = max(c.peerData, r.v())
		case typ == 0x11:
			id := r.v()
			n := r.v()
			if s := c.streamFor(id); s != nil {
				s.peerLimit = max(s.peerLimit, n)
			}
		case typ == 0x12:
			n := r.v()
			if n > maxStreamCount {
				return false, ErrProtocol
			}
			if !c.server && n > c.peerBidi {
				c.peerBidi = n
				c.advertiseBlocked = false
			}
		case typ == 0x16:
			n := r.v()
			if n > c.localBidi {
				return false, ErrProtocol
			}
			if n < c.localBidi {
				c.advertiseBidi = true
			}
		case typ == 0x13 || typ == 0x17:
			r.v()
		case typ == 0x14:
			r.v()
			if stats := c.senderStats; stats != nil && !r.bad {
				stats.DataBlockedReceived++
			}
		case typ == 0x15:
			r.v()
			r.v()
			if stats := c.senderStats; stats != nil && !r.bad {
				stats.StreamDataBlockedReceived++
			}
		case typ == 0x18:
			r.v()
			r.v()
			n := r.take(1)
			if n == nil || n[0] == 0 || n[0] > 20 {
				return false, ErrProtocol
			}
			r.take(uint64(n[0]) + 16)
		case typ == 0x19:
			sequence := r.v()
			if i != 2 || r.bad {
				return false, ErrProtocol
			}
			if err := c.retireClientCID(sequence, localSequence); err != nil {
				return false, err
			}
		case typ == pathChallengeType:
			c.receiveChallenge(r.take(8), firstChallenge)
			firstChallenge = false
		case typ == 0x1b:
			c.receivePathResponse(r.take(8))
		case typ == 7:
			if c.server {
				return false, ErrProtocol
			}
			r.take(r.v())
		case typ == 0x1e:
			if c.server {
				return false, ErrProtocol
			}
			c.confirmed = true
			c.peerValidated = true
			c.discard(1)
		default:
			return false, ErrProtocol
		}
		eliciting = true
	}
	if r.bad {
		return false, ErrProtocol
	}
	return eliciting, nil
}

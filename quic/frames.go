package quic

import "encoding/binary"

func (c *Conn) frames(i int, data []byte) (bool, error) {
	eliciting, err := c.framesAt(i, data, false, 0)
	return eliciting != 0, err
}

// framesAt returns the highest ack-eliciting frame type, or zero for a non-ack-eliciting packet.
func (c *Conn) framesAt(i int, data []byte, early bool, localSequence uint64) (uint64, error) {
	r := reader{b: data}
	var eliciting uint64
	firstChallenge := true
	duplicateHandshakeCrypto := false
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
		if typ != 0 && typ != newConnectionIDFrame && typ != 0x1a && typ != 0x1b {
			c.path.nonProbing = true
		}
		if early && (typ == 2 || typ == 3 || typ == 6 || typ == 7 || typ == 0x1a || typ == 0x1b || typ == 0x1e) {
			return 0, ErrProtocol
		}
		switch {
		case typ == 0:
			continue
		case typ == 2 || typ == 3:
			if err := c.acknowledge(i, &r, typ == 3); err != nil {
				return 0, err
			}
			continue
		case typ == 0x1c || typ == 0x1d:
			c.receiveClose(i, typ, &r)
			if r.bad {
				return 0, ErrProtocol
			}
			return 0, nil
		case typ == 1:
		case typ == 6:
			offset := r.v()
			p := r.take(r.v())
			s := &c.spaces[i]
			end := offset + uint64(len(p))
			if r.bad || end > cryptoLimit || !s.cryptoRanges.add(offset, end) {
				return 0, ErrProtocol
			}
			if i == 1 && len(p) != 0 && end <= s.cryptoRead {
				duplicateHandshakeCrypto = true
			}
			if end > s.cryptoRead {
				start := max(offset, s.cryptoRead)
				copy(s.cryptoIn[start:end], p[start-offset:])
			}
			if until := s.cryptoRanges.contiguous(); until > s.cryptoRead {
				if err := c.tls.HandleData(levels[i], s.cryptoIn[s.cryptoRead:until]); err != nil {
					return 0, err
				}
				s.cryptoRead = until
				if err := c.tlsEvents(); err != nil {
					return 0, err
				}
			}
		case i != 2:
			return 0, ErrProtocol
		case typ == 4 || typ == 5:
			id, code := r.v(), r.v()
			var final uint64
			if typ == 4 {
				final = r.v()
			}
			if r.bad {
				return 0, errFrameEncoding
			}
			s, err := c.streamForControl(id, typ == 5)
			if err != nil {
				return 0, err
			}
			if s == nil {
				break // Retired streams no longer keep their final size.
			}
			if typ == 5 {
				c.resetSend(s, code)
			} else if err := c.resetReceive(s, code, final); err != nil {
				return 0, err
			}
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
				return 0, ErrProtocol
			}
			if s == nil {
				if c.retired.contains(id / 4) {
					break
				}
				if !c.server || id/4 >= c.maxBidiSent || end > c.streamWindow {
					return 0, ErrProtocol
				}
				s = c.initStream(id)
				if s == nil {
					return 0, ErrProtocol
				}
			}
			fin := typ&1 != 0
			if (s.finReceived || s.recvReset) && (end > s.final || fin && end != s.final) ||
				fin && end < s.recvHigh {
				return 0, errFinalSize
			}
			if s.recvReset {
				break
			}
			delta := max(end, s.recvHigh) - s.recvHigh
			if end > s.maxStreamDataSent || delta > c.maxDataSent-c.recvTotal {
				return 0, ErrProtocol
			}
			c.recvTotal += delta
			s.recvHigh += delta
			if fin {
				s.finReceived = true
				s.final = end
			}
			if !s.recv.add(offset, end) {
				return 0, ErrProtocol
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
				return 0, ErrProtocol
			}
			if !c.server && n > c.peerBidi {
				c.peerBidi = n
				c.advertiseBlocked = false
			}
		case typ == 0x16:
			n := r.v()
			if n > c.localBidi {
				return 0, ErrProtocol
			}
			if n < c.localBidi {
				c.advertiseBidi = true
			}
		case typ == 0x13 || typ == 0x17:
			r.v()
		case typ == 0x14:
			limit := r.v()
			if r.bad {
				return 0, ErrProtocol
			}
			if stats := c.senderStats; stats != nil {
				stats.DataBlockedReceived++
			}
			if limit == c.localData {
				c.connWindowUpdate.blocked = true
			}
		case typ == 0x15:
			id, limit := r.v(), r.v()
			if r.bad {
				return 0, ErrProtocol
			}
			if stats := c.senderStats; stats != nil {
				stats.StreamDataBlockedReceived++
			}
			if s := c.streamFor(id); s != nil && !s.finReceived && !s.recvReset && limit == s.localLimit {
				s.windowUpdate.blocked = true
			}
		case typ == newConnectionIDFrame:
			if err := c.receiveNewConnectionID(&r); err != nil {
				return 0, err
			}
		case typ == retireConnectionIDFrame:
			sequence := r.v()
			if r.bad {
				return 0, errFrameEncoding
			}
			if err := c.retireClientCID(sequence, localSequence); err != nil {
				return 0, err
			}
		case typ == pathChallengeType:
			c.receiveChallenge(r.take(8), firstChallenge)
			firstChallenge = false
		case typ == 0x1b:
			c.receivePathResponse(r.take(8))
		case typ == 7:
			if c.server {
				return 0, ErrProtocol
			}
			r.take(r.v())
		case typ == 0x1e:
			if c.server {
				return 0, ErrProtocol
			}
			c.confirmed = true
			c.peerValidated = true
			c.discard(1)
		default:
			return 0, ErrProtocol
		}
		eliciting = max(eliciting, typ)
	}
	if r.bad {
		return 0, ErrProtocol
	}
	if duplicateHandshakeCrypto {
		c.probeHandshakeOnDuplicate()
	}
	return eliciting, nil
}

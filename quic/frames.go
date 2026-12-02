package quic

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
)

func (c *Conn) frames(i int, data []byte) (bool, error) {
	eliciting, _, err := c.framesAt(i, data, false, 0)
	return eliciting != 0, err
}

// framesAt returns the highest ack-eliciting frame type and, on error, the
// triggering frame type. A zero result means there is no such frame.
func (c *Conn) framesAt(i int, data []byte, early bool, localSequence uint64) (uint64, uint64, error) {
	if len(data) == 0 {
		return 0, 0, ErrProtocol
	}
	r := reader{b: data}
	var eliciting, typ uint64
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
		frameStart := len(r.b)
		typ = r.v()
		if r.bad {
			return 0, 0, errFrameEncoding
		}
		if typ != 0 && typ != newConnectionIDFrame && typ != 0x1a && typ != 0x1b {
			c.path.nonProbing = true
		}
		if early && (typ == 2 || typ == 3 || typ == 6 || typ == 7 || typ == 0x1b || typ == 0x1e) {
			return 0, typ, ErrProtocol
		}
		switch {
		case typ == 0:
			continue
		case typ == 2 || typ == 3:
			if err := c.acknowledge(i, &r, typ == 3); err != nil {
				return 0, typ, err
			}
			continue
		case typ == 0x1c || typ == 0x1d:
			if typ == 0x1d && i != 2 {
				return 0, typ, ErrProtocol
			}
			c.receiveClose(i, typ, &r)
			if r.bad {
				return 0, typ, errFrameEncoding
			}
			return 0, 0, nil
		case typ == 1:
		case typ == 6:
			offset := r.v()
			p := r.take(r.v())
			s := &c.spaces[i]
			end := offset + uint64(len(p))
			if r.bad || end > maxOffset {
				return 0, typ, errFrameEncoding
			}
			if end > cryptoLimit || !s.cryptoRanges.add(offset, end) {
				return 0, typ, errCryptoBuffer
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
					if i == 2 {
						err = postHandshakeTLSError(err, s.cryptoIn[:until])
					}
					return 0, typ, err
				}
				s.cryptoRead = until
				if err := c.tlsEvents(); err != nil {
					return 0, typ, err
				}
			}
		case typ == datagramFrame || typ == datagramLenFrame:
			if i != 2 || c.localDatagramSize == 0 {
				return 0, typ, ErrProtocol
			}
			n := uint64(len(r.b))
			if typ == datagramLenFrame {
				n = r.v()
			}
			p := r.take(n)
			if r.bad {
				return 0, typ, errFrameEncoding
			}
			if uint64(frameStart-len(r.b)) > c.localDatagramSize {
				return 0, typ, ErrProtocol
			}
			c.datagramIn.push(p, 0, early)
		case i != 2 && typ <= 0x1e:
			return 0, typ, ErrProtocol
		case typ == 4 || typ == 5:
			id, code := r.v(), r.v()
			var final uint64
			if typ == 4 {
				final = r.v()
			}
			if r.bad {
				return 0, typ, errFrameEncoding
			}
			s, err := c.streamForFrame(id, final, typ == 5)
			if err != nil {
				return 0, typ, err
			}
			if s == nil {
				break // Retired streams no longer keep their final size.
			}
			if typ == 5 {
				c.resetSend(s, code)
			} else if err := c.resetReceive(s, code, final); err != nil {
				return 0, typ, err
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
			end := offset + uint64(len(p))
			if r.bad || end > maxOffset {
				return 0, typ, errFrameEncoding
			}
			s, err := c.streamForFrame(id, end, false)
			if err != nil {
				return 0, typ, err
			}
			if s == nil {
				break // Retired stream.
			}
			fin := typ&1 != 0
			if (s.finReceived || s.recvReset) && (end > s.final || fin && end != s.final) ||
				fin && end < s.recvHigh {
				return 0, typ, errFinalSize
			}
			if s.recvReset {
				break
			}
			delta := max(end, s.recvHigh) - s.recvHigh
			if end > s.maxStreamDataSent || delta > c.maxDataSent-c.recvTotal {
				return 0, typ, errFlowControl
			}
			s.receivedEarly = s.receivedEarly || early && (len(p) != 0 || fin)
			c.recvTotal += delta
			s.recvHigh += delta
			if fin {
				s.finReceived = true
				s.final = end
			}
			if s.stopSending != resetNone {
				c.discardStoppedStream(s)
				break
			}
			if !s.recv.add(offset, end) {
				return 0, typ, errInternal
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
			if r.bad {
				return 0, typ, errFrameEncoding
			}
			next := c.nextBidi
			if id&2 != 0 {
				next = c.nextUni
			}
			if !c.canWrite(id) || c.localStream(id) && id/4 >= next {
				return 0, typ, errStreamState
			}
			if s := c.streamFor(id); s != nil {
				s.peerLimit = max(s.peerLimit, n)
			}
		case typ == 0x12 || typ == 0x13:
			n := r.v()
			if n > maxStreamCount {
				return 0, typ, errFrameEncoding
			}
			if typ == 0x12 && !c.server && n > c.peerBidi {
				c.peerBidi = n
				c.advertiseBlocked = false
			} else if typ == 0x13 && n > c.peerUni {
				c.peerUni = n
				c.advertiseUniBlocked = false
			}
		case typ == 0x16 || typ == 0x17:
			n := r.v()
			if n > maxStreamCount {
				return 0, typ, errFrameEncoding
			}
			limit, advertise := c.localBidi, &c.advertiseBidi
			if typ == 0x17 {
				limit, advertise = c.localUni, &c.advertiseUni
			}
			if n > limit {
				return 0, typ, ErrProtocol
			}
			if n < limit {
				*advertise = true
			}
		case typ == 0x14:
			limit := r.v()
			if r.bad {
				return 0, typ, errFrameEncoding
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
				return 0, typ, errFrameEncoding
			}
			if !c.canRead(id) {
				return 0, typ, errStreamState
			}
			if stats := c.senderStats; stats != nil {
				stats.StreamDataBlockedReceived++
			}
			if s := c.streamFor(id); s != nil && !s.finReceived && !s.recvReset && s.stopSending == resetNone && limit == s.localLimit {
				s.windowUpdate.blocked = true
			}
		case typ == newConnectionIDFrame:
			if err := c.receiveNewConnectionID(&r); err != nil {
				return 0, typ, err
			}
		case typ == retireConnectionIDFrame:
			sequence := r.v()
			if r.bad {
				return 0, typ, errFrameEncoding
			}
			if err := c.retireClientCID(sequence, localSequence); err != nil {
				return 0, typ, err
			}
		case typ == pathChallengeType:
			c.receiveChallenge(r.take(8), firstChallenge)
			firstChallenge = false
		case typ == 0x1b:
			c.receivePathResponse(r.take(8))
		case typ == 7:
			if c.server {
				return 0, typ, ErrProtocol
			}
			if token := r.take(r.v()); len(token) == 0 {
				return 0, typ, errFrameEncoding
			}
		case typ == 0x1e:
			if c.server {
				return 0, typ, ErrProtocol
			}
			c.confirmed = true
			c.peerValidated = true
			c.discard(1)
		default:
			return 0, typ, errFrameEncoding
		}
		eliciting = max(eliciting, typ)
	}
	if r.bad {
		return 0, typ, errFrameEncoding
	}
	if duplicateHandshakeCrypto {
		c.probeHandshakeOnDuplicate()
	}
	return eliciting, 0, nil
}

// crypto/tls can report internal_error for a post-handshake KeyUpdate.
// Check the reassembled TLS messages for the alert required by RFC 9001 §6.
func postHandshakeTLSError(err error, data []byte) error {
	var alert tls.AlertError
	if !errors.As(err, &alert) || alert != 80 { // internal_error
		return err
	}
	const keyUpdate = 24
	for len(data) >= 4 {
		length := 4 + (int(data[1])<<16 | int(data[2])<<8 | int(data[3]))
		if len(data) < length {
			break
		}
		if data[0] == keyUpdate && length == 5 && data[4] <= 1 {
			return tls.AlertError(10) // unexpected_message
		}
		data = data[length:]
	}
	return err
}

package quic

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// Receive processes a batch. Datagram storage may be reused immediately.
func (c *Conn) Receive(now Time, batch []Datagram) error {
	return c.receiveFrom(now, batch, netip.AddrPort{})
}

func (c *Conn) receiveFrom(now Time, batch []Datagram, source netip.AddrPort) error {
	if c.close.state >= Draining || c.integrityLimit != 0 && c.authFailures >= c.integrityLimit {
		return nil
	}
	c.setTime(now)
	for _, d := range batch {
		if isVersionNegotiation(d.Data) {
			if c.detectStatelessReset(now, d.Data, source) {
				return nil
			}
			if len(d.Data) <= c.udpPayload && source == c.path.peer {
				if err := c.receiveVersionNegotiation(d.Data); err != nil {
					c.err = err
					c.Close()
					return err
				}
			}
			continue
		}
		if c.udpPayload != 0 && len(d.Data) > c.udpPayload || c.server && len(d.Data) < minInitialSize && len(d.Data) >= 5 && d.Data[0]&0x80 != 0 && packetKind(d.Data[0], binary.BigEndian.Uint32(d.Data[1:5])) == 0 {
			if c.detectStatelessReset(now, d.Data, source) {
				return nil
			}
			continue
		}
		c.path.source, c.path.received = source, len(d.Data)
		if source == c.path.peer {
			c.receivedBytes += len(d.Data)
		}
		for b := d.Data; len(b) > 0; {
			n, decrypted, frame, err := c.receivePacket(b, d.ECN, now)
			if len(b) == len(d.Data) && !decrypted && c.detectStatelessReset(now, d.Data, source) {
				return nil
			}
			if b[0]&0x80 != 0 && c.deferred != nil && err == nil {
				frame, err = c.replayDeferred()
			}
			if err != nil {
				c.err = err
				c.startClose(transportCode(err), frame, false, "")
				return err
			}
			if c.close.state >= Draining {
				return nil
			}
			if n <= 0 {
				break
			}
			b = b[n:]
		}
	}
	return nil
}
func (c *Conn) receivePacket(b []byte, ecn ECN, receivedAt Time) (int, bool, uint64, error) {
	i, off, end := 2, 1+c.localLen, len(b)
	var src []byte
	var localSequence uint64
	early := false
	version := c.versions.current
	if b[0]&0x80 != 0 {
		var dst []byte
		var ok bool
		off, dst, src, ok = longHeader(b)
		if !ok {
			return 0, false, 0, nil
		}
		version = binary.BigEndian.Uint32(b[1:5])
		switch packetKind(b[0], version) {
		case 0:
			i = 0
		case 1:
			early = true
		case 2:
			i = 1
		case 3:
			if b[0]&0x40 != 0 && version == c.versions.original && version == c.versions.current {
				return 0, false, 0, c.receiveRetry(b, dst, src, off)
			}
			return 0, false, 0, nil
		default:
			return 0, false, 0, nil
		}
		if !equalCID(dst, c.local[:c.localLen]) && !(c.server && (i == 0 || early) && equalCID(dst, c.initialDestination())) {
			return 0, false, 0, nil
		}
		r := reader{b: b[off:]}
		var tokenLen uint64
		if i == 0 {
			tokenLen = r.v()
			r.take(tokenLen)
		}
		n := r.v()
		if r.bad || n > uint64(len(r.b)) {
			return 0, false, 0, nil
		}
		off = len(b) - len(r.b)
		end = off + int(n)
		if b[0]&0x40 == 0 || !c.server && tokenLen != 0 {
			return end, false, 0, nil
		}
	} else {
		if b[0]&0x40 == 0 || len(b) < off {
			return 0, false, 0, nil
		}
		if c.server || c.localLen != 8 {
			if !equalCID(b[1:off], c.local[:c.localLen]) {
				return 0, false, 0, nil
			}
		} else {
			var ok bool
			localSequence, ok = c.matchClientCID([8]byte(b[1:off]))
			if !ok {
				return 0, false, 0, nil
			}
		}
	}
	s := &c.spaces[i]
	key := &s.rx
	if i == 0 && version != c.versions.current {
		var err error
		key, err = c.alternateInitialKey(version)
		if err != nil || key == nil {
			return end, false, 0, err
		}
	} else if !early && version != c.versions.current {
		// A v2 Handshake can precede the v2 Initial that selects its version.
		if i == 1 && !c.server && !c.gotRemote && c.versions.enabled && key.aead == nil && end >= off+20 {
			c.deferPacket(i, b[:end], ecn)
		}
		return end, false, 0, nil
	}
	if early {
		if !c.server || version != c.versions.original {
			return end, false, 0, nil
		}
		key = &c.early
	}
	// crypto/tls provides the 1-RTT read key after handshake completion,
	// so the same key check gates Handshake and 1-RTT (RFC 9001 §5.7).
	if s.discarded || key.aead == nil || end > len(c.scratch) || end < off+20 {
		if key.aead == nil && i != 0 && !early && end >= off+20 {
			c.deferPacket(i, b[:end], ecn)
		}
		return end, false, 0, nil
	}
	p := c.scratch[:end]
	copy(p, b[:end])
	mask := key.headerMask(p[off+4 : off+20])
	bits := byte(0x1f)
	if i != 2 || early {
		bits = 0xf
	}
	p[0] ^= mask[0] & bits
	n := int(p[0]&3) + 1
	var truncated uint64
	for j := 0; j < n; j++ {
		p[off+j] ^= mask[j+1]
		truncated = truncated<<8 | uint64(p[off+j])
	}
	expected := s.oldestPN
	if s.recv.n > 0 {
		expected = max(expected, s.recv.a[s.recv.n-1].end)
	}
	pn := decodePN(expected, truncated, uint(n*8))
	h := p[:off+n]
	var alternate *packetKey
	if i == 2 && !early {
		if s.rxOld.aead != nil {
			alternate = &s.rxOld
		}
		if (p[0]&4 != 0) != s.rxPhase {
			key = &s.rxNext
			if pn < s.phaseStart && alternate != nil {
				key, alternate = alternate, key
			}
		}
	}
	if key.aead == nil {
		return end, false, 0, nil
	}
	data, err := key.aead.Open(p[off+n:off+n], key.packetNonce(pn), p[off+n:], h)
	if err != nil && alternate != nil {
		// The previous and next keys have the same phase bit. Try both on
		// failure while the old key is retained, even for an apparent current
		// phase, so failed authentication does the same work for either bit.
		// The first Open may have overwritten the ciphertext in scratch.
		fallback, fallbackErr := alternate.aead.Open(p[off+n:off+n], alternate.packetNonce(pn), b[off+n:end], h)
		if key != &s.rx {
			key, data, err = alternate, fallback, fallbackErr
		}
	}
	if err != nil {
		c.authFailures++
		return end, false, 0, c.checkIntegrityLimit(key.suite)
	}
	if c.close.state == Active {
		switch key {
		case &s.rxOld:
			if pn > s.phaseStart {
				return end, true, 0, errKeyUpdate
			}
			s.largestOldPN = max(s.largestOldPN, pn)
		case &s.rx:
			if pn < s.phaseStart {
				if pn < s.largestOldPN {
					return end, true, 0, errKeyUpdate
				}
				s.phaseStart = pn
			}
		}
		// Authenticate duplicates before deciding whether to check for a reset.
		if pn < expected && (pn < s.oldestPN || s.recv.contains(pn)) {
			return end, true, 0, nil
		}
	}
	reserved := (i == 2 && !early && p[0]&0x18 != 0) || ((i != 2 || early) && p[0]&0x0c != 0)
	if c.close.state == Closing {
		if c.path.source != c.path.peer {
			return end, true, 0, nil
		}
		// Authenticate first, then respond at a limited rate. Peers in closing
		// state can retransmit the exact same packet.
		c.queueClose()
		if !early && !reserved {
			c.findPeerClose(i, data)
		}
		return end, true, 0, nil
	}
	if reserved {
		return end, true, 0, ErrProtocol
	}
	if key == &s.rxNext {
		if !c.confirmed || pn < expected {
			return end, true, 0, errKeyUpdate
		}
		s.rxOld, s.rx = s.rx, s.rxNext
		s.oldKeyUntil = c.now + 3*c.ptoPeriod(2)
		s.rxPhase = !s.rxPhase
		s.phaseStart = pn
		s.largestOldPN = max(expected, 1) - 1
		if err := s.rx.next(&s.rxNext); err != nil {
			return end, true, 0, err
		}
		if s.txPhase != s.rxPhase {
			if err := s.advanceWriteKeys(); err != nil {
				return end, true, 0, err
			}
		}
	}
	if c.path.source != c.path.peer && (i != 2 || early || !c.confirmed) {
		return end, true, 0, nil
	}
	initial := &c.peerCIDs.initial
	if i != 2 && c.gotRemote && !equalCID(src, initial.id[:initial.length]) {
		return end, true, 0, nil
	}
	if !c.server && i == 0 && version != c.versions.current {
		if err := c.setInitialKeys(version); err != nil {
			return end, true, 0, err
		}
		c.versions.current = version
		c.versions.alternateRX = packetKey{}
	}
	if !c.gotRemote && i == 0 {
		c.setInitialPeerCID(src)
		c.versions.restartConfig = nil
	}
	if c.server && i == 1 {
		c.validated = true
		c.peerValidated = true
		c.discard(0)
		c.versions.alternateRX = packetKey{}
	}
	c.resetIdle()
	c.lastReceive = c.now
	c.sentSinceReceive = false
	if pn >= expected {
		s.largestReceivedAt = receivedAt
	}
	if pn == expected && s.recv.n > 0 {
		// Extend the newest range directly for in-order packets.
		s.recv.a[s.recv.n-1].end = pn + 1
	} else if !s.recv.add(pn, pn+1) {
		old := s.recv.a[0]
		if pn < old.start {
			return end, true, 0, nil
		}
		s.oldestPN = old.end
		s.recv.n--
		copy(s.recv.a[:], s.recv.a[1:])
		s.recv.add(pn, pn+1)
	}
	if early {
		c.session.EarlyData = true
	}
	c.path.nonProbing = false
	confirmed := c.confirmed
	eliciting, frame, err := c.framesAt(i, data, early, localSequence)
	if err == nil && c.close.state == Active && c.path.source != c.path.peer &&
		c.path.nonProbing && pn >= expected {
		c.changePeer()
	}
	if err == nil && c.close.state == Active && i == 2 && localSequence > c.clientCIDs.latestUsed {
		err = c.supplyClientCIDs(localSequence)
	}
	if !s.discarded && s.recv.n > 0 {
		if ecn >= ECT1 && ecn <= CE {
			s.receivedECN[ecn]++
		}
		if eliciting != 0 && pn >= s.oldestPN && err == nil {
			s.largestEliciting = max(s.largestEliciting, pn+1)
			s.ackHasNonPing = s.ackHasNonPing || eliciting > 1
			s.scheduleACK(receivedAt, i != 2 || !confirmed || pn != expected || ecn == CE)
		}
	}
	return end, true, frame, err
}
func equalCID(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i, v := range a {
		if v != b[i] {
			return false
		}
	}
	return true
}

// Send writes datagrams into entries with at least MaxUDPPayloadSize capacity.
// The resulting Data slices are valid until the caller reuses the buffers.
func (c *Conn) Send(now Time, out []Datagram) int {
	if c.close.state >= Draining || c.close.state == Active && c.err != nil {
		return 0
	}
	c.setTime(now)
	c.handlePMTUTimeout()
	c.pacingBlocked = false
	limit := c.MaxUDPPayloadSize()
	c.pacingLimit = -1
	credit := -1
	if c.confirmed && c.close.state == Active && c.srtt > 0 {
		credit = c.pacing.budget(c.now, c.srtt, c.cwnd, limit)
	}
	flight := c.inFlight
	if credit >= 0 {
		c.pacingLimit = flight + credit
	}
	n := c.sendBatch(out, limit)
	if n != 0 && c.gotRemote {
		c.peerCIDs.recordSends(out[:n], c.path.peer)
	}
	if credit >= 0 {
		c.pacing.sent(c.now, c.srtt, c.cwnd, limit, max(0, c.inFlight-flight), c.pacingBlocked)
	}
	if s := c.senderStats; s != nil {
		s.PeakBytesInFlight = max(s.PeakBytesInFlight, c.inFlight)
		if c.confirmed && c.close.state == Active && len(out) != 0 {
			s.reason = sendReady
			if n < len(out) && cap(out[n].Data) >= limit {
				s.reason = c.senderLimit(limit)
			}
		}
	}
	return n
}

func (c *Conn) amplificationBlocked(size int) bool {
	return c.server && !c.validated && c.sentBytes+size > 3*c.receivedBytes
}

func (c *Conn) sendBatch(out []Datagram, limit int) int {
	firstSpace := 0
	for firstSpace < 2 && c.spaces[firstSpace].discarded {
		firstSpace++
	}
	app := &c.spaces[2]
	for j := range out {
		out[j].ECN = NotECT
		out[j].probeOwner = nil
		out[j].pathAddr = netip.AddrPort{}
		canSendDatagram := cap(out[j].Data) >= limit && !c.amplificationBlocked(limit)
		// Give an expired delayed ACK the regular send slot. Path and PMTU
		// probes can carry an ACK but leave it pending for a regular packet.
		ackDue := canSendDatagram && c.close.state == Active && app.ackCount != 0 && c.now >= app.ackAt
		if !ackDue && c.sendPath(&out[j]) {
			continue
		}
		// Reserve send slots for recovery before attempting another PMTU probe.
		if size := c.mtu.target; !ackDue && c.probes[2] == 0 && c.pmtuReady() && (!c.server || c.validated) && cap(out[j].Data) >= size &&
			c.inFlight+size <= c.cwnd && c.spaces[2].active < len(c.spaces[2].sent)-2 {
			if n := c.sendPacket(2, out[j].Data[:0:size], true, nil, false, 0); n != 0 {
				out[j].Data = out[j].Data[:n]
				out[j].probeOwner, out[j].probeNumber = c, c.mtu.probe
				c.sentBytes += n
				continue
			}
		}
		if !canSendDatagram {
			n := c.sendWithRemainingAmplificationCredit(out[j].Data, limit)
			if n == 0 {
				return j
			}
			out[j].Data = out[j].Data[:n]
			c.sentBytes += n
			continue
		}
		written := false
		wasActive := c.close.state == Active
		for i := firstSpace; i < len(c.spaces); i++ {
			if n := c.sendPacket(i, out[j].Data[:0:limit], false, nil, false, 0); n > 0 {
				out[j].Data = out[j].Data[:n]
				c.sentBytes += n
				written = true
				break
			}
			if wasActive && c.close.state == Closing {
				// A key limit can queue a close in a space already visited.
				i = firstSpace - 1
				wasActive = false
			}
		}
		if !written {
			if c.inFlight == 0 && c.appLimitedSince < 0 {
				c.appLimitedSince = c.now
			}
			return j
		}
	}
	if len(out) != 0 && c.pacingLimit >= 0 && c.inFlight+limit > c.pacingLimit && c.inFlight+limit <= c.cwnd {
		c.pacingBlocked = true
	}
	return len(out)
}

// Send small application packets, such as HTTP/3 SETTINGS, once all of
// the server's TLS flight has been sent. Keep enough room for an ACK and
// a stream frame, and leave any outstanding handshake probes first in line.
func (c *Conn) sendWithRemainingAmplificationCredit(b []byte, limit int) int {
	if !c.server || c.validated || cap(b) < limit || !c.CanSend1RTT() ||
		c.spaces[0].hasPendingCrypto() || c.spaces[1].hasPendingCrypto() || c.probes[0] != 0 || c.probes[1] != 0 {
		return 0
	}
	credit := 3*c.receivedBytes - c.sentBytes
	const headerAndTag = 1 + 4 + 16 // Excludes the destination connection ID.
	if credit < headerAndTag+c.remoteLen+maxAckSize+minProbeFrameSpace {
		return 0
	}
	return c.sendPacket(2, b[:0:credit], false, nil, false, 0)
}

const minProbeFrameSpace = 20

// minSize is nonzero for a Handshake probe coalesced after a server Initial.
func (c *Conn) sendPacket(i int, b []byte, mtuProbe bool, pathFrames []byte, probingOnly bool, minSize int) int {
	return c.sendPacketWithCID(i, b, mtuProbe, pathFrames, probingOnly, minSize, nil)
}

func (c *Conn) sendPacketWithCID(i int, b []byte, mtuProbe bool, pathFrames []byte, probingOnly bool, minSize int, cid *peerCID) int {
	s := &c.spaces[i]
	key := &s.tx
	early := i == 2 && key.aead == nil && c.EarlyReady()
	if early {
		key = &c.early
	}
	if s.discarded || key.aead == nil {
		return 0
	}
	closing := c.close.state == Closing
	if closing {
		if c.close.pending&(1<<i) == 0 || key.sealed >= key.sealLimit || mtuProbe || len(pathFrames) != 0 {
			return 0
		}
	} else if key.sealed >= key.updateAt {
		updated := false
		if i == 2 && !early {
			updated, _ = c.UpdateKeys()
		}
		if !updated {
			// Reserve the remaining key budget for CONNECTION_CLOSE.
			c.err = errAEADLimit
			c.startClose(uint64(errAEADLimit), 0, false, "")
			return 0
		}
	}
	if i != 2 || early {
		kind, version := byte(0), c.versions.current
		if i == 1 {
			kind = 2
		} else if early {
			kind, version = 1, c.versions.original
		}
		b = append(b, longFirst(kind, 3, version))
		b = binary.BigEndian.AppendUint32(b, version)
		b = append(b, byte(c.remoteLen))
		b = append(b, c.remote[:c.remoteLen]...)
		b = append(b, byte(c.localLen))
		b = append(b, c.local[:c.localLen]...)
		if i == 0 {
			b = varint(b, uint64(c.retryTokenLen))
			b = append(b, c.retryToken[:c.retryTokenLen]...)
		}
		b = append(b, 0, 0)
	} else {
		first := byte(0x43)
		if s.txPhase {
			first |= 4
		}
		b = append(b, first)
		if cid == nil {
			b = append(b, c.remote[:c.remoteLen]...)
		} else {
			b = append(b, cid.id[:cid.length]...)
		}
	}
	off := len(b)
	ackDue := !early && (s.ack || s.ackCount != 0 && c.now >= s.ackAt)
	pn := s.next
	b = binary.BigEndian.AppendUint32(b, uint32(pn))
	var ackThrough uint64
	// Initial and Handshake ACKs can expose lost CRYPTO to the peer even
	// when only ACK-only packets arrived. Piggyback their ranges as well.
	if !early && !probingOnly && (ackDue || s.largestEliciting > s.oldestPN || i < 2 && s.recv.n != 0) {
		before := len(b)
		var delay uint64
		if i == 2 {
			delay = uint64(max(0, c.now-s.largestReceivedAt)) / 8000
		}
		reserve := max(pathFrameLen, len(pathFrames))
		if minSize != 0 {
			reserve = minProbeFrameSpace
		}
		if (len(pathFrames) != 0 || minSize != 0) && cap(b)-len(b)-16-reserve < maxAckSize {
			// Address validation and coalescing can have less space for ACKs.
			var scratch [maxAckSize]byte
			ack := appendAck(scratch[:0], &s.recv, delay, s.receivedECN)
			if len(ack) <= cap(b)-len(b)-16-reserve {
				b = append(b, ack...)
			} else if minSize != 0 {
				// Coalesce only when the Handshake probe can carry its ACK.
				return 0
			}
		} else {
			b = appendAck(b, &s.recv, delay, s.receivedECN)
		}
		if len(b) > before {
			ackThrough = s.recv.a[s.recv.n-1].end
		}
	}
	var body segment
	var datagram *queuedDatagram
	probing := !closing && c.probes[i] != 0
	canSend := i != 2 || probing || c.pacingLimit < 0 || c.inFlight+cap(b) <= c.pacingLimit
	if len(pathFrames) != 0 {
		body.kind = 1
	} else if mtuProbe {
		if !canSend && c.inFlight+c.MaxUDPPayloadSize() > c.pacingLimit {
			c.pacingBlocked = true
			return 0
		}
		body.kind = pmtuPing
	} else if !closing && (probing && s.active < len(s.sent) || c.inFlight+cap(b) <= c.cwnd && s.active < len(s.sent)-2) {
		if canSend {
			budget := cap(b) - len(b) - 16
			body = c.nextSegment(i, probing, uint64(budget))
			if body.kind == 0 && i == 2 && !early && c.datagramOut.count != 0 {
				if d := c.nextDatagram(); d != nil {
					size := 1 + len(d.data)
					if !ackDue && size > budget {
						// Leave room for a full-sized DATAGRAM by omitting an optional ACK.
						b, ackThrough = b[:off+4], 0
						budget = cap(b) - len(b) - 16
					}
					if size <= budget {
						datagram = d
						// Account for an ack-eliciting packet with no retransmittable body.
						body.kind = 1
					}
				}
			}
			if body.kind == 0 && i == 2 && c.confirmed && !early &&
				(ackDue && ackThrough != 0 && c.shouldElicitACK(s) || c.now >= c.livenessTimeout()) {
				body.kind = 1
			}
			if i == 0 && c.server && probing && body.kind == 1 && c.probes[1] != 0 {
				// Give Handshake the remaining probe when Initial has no
				// more CRYPTO to send in this round.
				body = segment{}
			}
		} else {
			c.pacingBlocked = true
		}
	}
	if !closing && !ackDue && body.kind == 0 {
		return 0
	}
	s.next++
	if s.next > uint64(len(s.history)) {
		s.historyFloor = max(s.historyFloor, s.next-uint64(len(s.history)))
	}
	history := s.previous(pn)
	*history = packetHistory{time: c.now, ackThrough: ackThrough, rttKnown: c.srtt != 0, eliciting: body.kind != 0}
	// A probe can be lost because its path or size is still unvalidated.
	// Keep the regular ACK scheduled so the probe cannot suppress it.
	if ackThrough != 0 && !mtuProbe && len(pathFrames) == 0 {
		s.ack, s.ackCount, s.ackHasNonPing = false, 0, false
	}
	if closing {
		b = c.appendClose(i, b)
		c.close.pending &^= 1 << i
	} else if len(pathFrames) != 0 {
		b = append(b, pathFrames...)
		if cap(b) >= minInitialSize {
			clear(b[len(b) : minInitialSize-16])
			b = b[:minInitialSize-16]
		}
	} else if mtuProbe {
		b = append(b, 1)
		clear(b[len(b) : cap(b)-16])
		b = b[:cap(b)-16]
	} else if datagram != nil {
		b = append(b, datagramFrame)
		b = append(b, datagram.data...)
		c.datagramOut.pop()
	} else {
		b = c.appendSegment(i, b, body)
		if body.kind == 4 {
			history.resetStream = body.stream + 1
		}
		if body.kind == retireConnectionIDFrame {
			history.retirePeerCID = body.stream + 1
			c.peerCIDs.sentRetirement(body.stream, pn)
		}
		if body.kind == 6 {
			if c.server && probing && i < 2 {
				for {
					p := s.nextCrypto(true, cap(b)-len(b)-16)
					if p.kind == 0 {
						break
					}
					b = c.appendSegment(i, b, p)
					// Recovery can use one span: any gaps were already ACKed.
					body.length = uint16(p.offset-body.offset) + p.length
				}
			}
			history.crypto = cryptoSpan{offset: uint16(body.offset), length: body.length}
		}
		if early && body.kind == 8 && !probing {
			// Pack short early requests into the same datagram so more
			// fit within the initial congestion window and path queue.
			var extra earlyStreamSegments
			for j := range extra {
				budget := cap(b) - len(b) - 16
				if budget < 20 {
					break
				}
				p := c.nextStreamSegment(uint64(budget))
				if p.kind == 0 {
					break
				}
				extra[j] = p
				b = c.appendSegment(i, b, p)
			}
			if extra[0].kind != 0 {
				if s.earlyStreams == nil {
					s.earlyStreams = make(map[uint64]earlyStreamSegments)
				}
				s.earlyStreams[pn] = extra
			}
		}
	}
	coalesced := 0
	if i == 0 && c.server && probing && body.kind != 0 && c.probes[1] != 0 {
		// Leave the Initial unpadded while trying Handshake in the tail.
		// The Handshake packet pads the complete datagram if it fits.
		end := len(b) + 16
		handshake := &c.spaces[1]
		const headerAndTag = 13 + 16 // Excludes the connection IDs.
		if cap(b)-end >= headerAndTag+c.remoteLen+c.localLen+minProbeFrameSpace && handshake.active < len(handshake.sent) {
			handshakePN := handshake.next
			coalesced = c.sendPacket(1, b[end:end], false, nil, false, max(1, minInitialSize-end))
			if coalesced != 0 && c.probes[0] == 2 && s.coversUnackedCrypto(history.crypto) &&
				handshake.coversUnackedCrypto(handshake.previous(handshakePN).crypto) {
				// Either datagram can deliver the complete outstanding flight.
				s.cryptoProbeFrom, handshake.cryptoProbeFrom = 0, 0
			}
		}
	} else if i == 1 && !c.server && probing && body.kind != 0 {
		coalesced = c.coalesceApplicationProbe(b)
	}
	padTo := minSize
	if i == 0 && coalesced == 0 && (!c.server || body.kind != 0 || closing) {
		padTo = minInitialSize
	}
	for len(b) < padTo-16 {
		b = append(b, 0)
	}
	if i != 2 || early {
		binary.BigEndian.PutUint16(b[off-2:off], 0x4000|uint16(len(b)-off+16))
	}
	b = key.aead.Seal(b[:off+4], key.packetNonce(pn), b[off+4:], b[:off+4])
	key.sealed++
	mask := key.headerMask(b[off+4 : off+20])
	bits := byte(0xf)
	if i == 2 && !early {
		bits = 0x1f
	}
	b[0] ^= mask[0] & bits
	for j := 0; j < 4; j++ {
		b[off+j] ^= mask[j+1]
	}
	if i == 2 && !closing {
		s.ackOnlySent = body.kind == 0
	}
	if body.kind != 0 {
		s.sent[s.active] = sentPacket{pn: pn, time: c.now, size: len(b), body: body}
		s.active++
		if mtuProbe {
			c.mtu.probe = pn + 1
			c.mtu.attempts++
			c.mtu.next = c.now + max(1e9, 3*c.ptoPeriod(2))
		} else {
			s.lastEliciting = c.now
		}
		if c.appLimitedSince >= 0 {
			if c.cubicEpoch >= 0 {
				c.cubicEpoch += c.now - c.appLimitedSince
			}
			if c.undo.event != 0 && c.undo.prior.cubicEpoch >= 0 {
				c.undo.prior.cubicEpoch += c.now - c.appLimitedSince
			}
			c.appLimitedSince = -1
		}
		c.inFlight += len(b)
		if !c.sentSinceReceive {
			c.resetIdle()
			c.sentSinceReceive = true
		}
		if probing && !mtuProbe && len(pathFrames) == 0 && minSize == 0 {
			if i == 2 && !early {
				// Any ack-eliciting packet in the new phase can confirm the update.
				c.keyUpdatePing = false
			}
			c.probes[i]--
			if c.server && i < 2 && c.probes[1-i] != 0 {
				// Both handshake spaces share the two-datagram PTO budget.
				c.probes[1-i]--
			}
		}
	}
	if !c.server && i == 1 {
		// Normally bytes in flight only increase during Send. This discard
		// can retire Initial packets before the end of the batch.
		if stats := c.senderStats; stats != nil {
			stats.PeakBytesInFlight = max(stats.PeakBytesInFlight, c.inFlight)
		}
		c.discard(0)
		c.versions.alternateRX = packetKey{}
	}
	if early {
		c.session.EarlyData = true
	}
	return len(b) + coalesced
}

func (c *Conn) coalesceApplicationProbe(b []byte) int {
	s := &c.spaces[2]
	end := len(b) + 16
	const headerAndTag = 1 + 4 + 16 // Excludes the destination connection ID.
	if s.tx.aead == nil || !c.hasRecoveryPackets(2) || s.active == len(s.sent) ||
		cap(b)-end < headerAndTag+c.remoteLen+maxAckSize+minProbeFrameSpace {
		return 0
	}
	// RFC 9002 §6.2.4. Probe both spaces within the same datagram so
	// that losing Finished does not postpone request recovery.
	c.probes[2] = 1
	n := c.sendPacket(2, b[end:end], false, nil, false, 0)
	c.probes[2] = 0
	return n
}

const (
	maxAckRanges = 8
	maxAckSize   = 2 + 8*(6+2*(maxAckRanges-1)) // Type, range count, and up to eight bytes per varint.
)

func appendAck(b []byte, s *ranges, delay uint64, ecn [4]uint64) []byte {
	last := s.a[s.n-1]
	// Keep the ACK frame bounded so there is always room for a segment.
	n := min(s.n, maxAckRanges)
	typ := byte(2)
	if ecn[ECT0]|ecn[ECT1]|ecn[CE] != 0 {
		typ = 3
	}
	b = append(b, typ)
	b = varint(b, last.end-1)
	b = varint(b, delay)
	b = append(b, byte(n-1))
	b = varint(b, last.end-last.start-1)
	for i := s.n - 2; i >= s.n-n; i-- {
		p := s.a[i]
		b = varint(b, last.start-p.end-1)
		b = varint(b, p.end-p.start-1)
		last = p
	}
	if typ == 3 {
		b = varint(b, ecn[ECT0])
		b = varint(b, ecn[ECT1])
		b = varint(b, ecn[CE])
	}
	return b
}
func (c *Conn) nextSegment(i int, probing bool, budget uint64) segment {
	s := &c.spaces[i]
	if probing {
		if p := s.nextCrypto(true, int(budget)); p.kind != 0 {
			return p
		}
	}
	for s.retries > 0 {
		s.retries--
		p := c.pendingSegment(s.retry[s.retries])
		if p.kind == 0 {
			continue
		}
		head := fitSegment(p, budget)
		if head.length < p.length {
			p.offset += uint64(head.length)
			p.length -= head.length
			s.retry[s.retries] = p
			s.retries++
		}
		return head
	}
	if probing {
		if p := c.nextOutstandingProbe(s, budget); p.kind != 0 {
			return p
		}
	}
	if !probing && s.hasPendingCrypto() {
		cryptoBudget := int(budget)
		if i != 2 {
			cryptoBudget = min(cryptoBudget, minInitialSize-64)
		}
		if p := s.nextCrypto(false, cryptoBudget-11); p.kind != 0 {
			return p
		}
	}
	if i == 2 {
		if s.tx.aead != nil {
			if p := c.peerCIDs.nextRetirement(budget); p.kind != 0 {
				return p
			}
		}
		if pending := c.clientCIDs.pending; pending != 0 && s.tx.aead != nil && budget >= maxNewClientCIDFrameSize {
			index := bits.TrailingZeros8(pending)
			c.clientCIDs.pending &^= 1 << index
			return segment{kind: newConnectionIDFrame, offset: c.clientCIDs.entries[index].sequence}
		}
		if c.keyUpdatePing && !probing {
			c.keyUpdatePing = false
			return segment{kind: 1}
		}
		if c.handshakeDone {
			c.handshakeDone = false
			return segment{kind: 0x1e}
		}
		if c.advertiseBidi {
			c.advertiseBidi = false
			c.maxBidiSent = c.localBidi
			return segment{kind: 0x12, offset: c.localBidi}
		}
		if c.advertiseBlocked {
			c.advertiseBlocked = false
			return segment{kind: 0x16, offset: c.peerBidi}
		}
		if c.advertiseUni {
			c.advertiseUni = false
			c.maxUniSent = c.localUni
			return segment{kind: 0x13, offset: c.localUni}
		}
		if c.advertiseUniBlocked {
			c.advertiseUniBlocked = false
			return segment{kind: 0x17, offset: c.peerUni}
		}
		if c.connWindowUpdate.blocked {
			c.refreshDataLimit()
		}
		if c.advertiseData {
			c.advertiseData = false
			// Credit becomes usable once advertised, including when a
			// RESET_STREAM frees space while a packet is being parsed.
			c.maxDataSent = c.localData
			return segment{kind: 0x10, offset: c.localData}
		}
		for j := range c.streams {
			t := &c.streams[j]
			if t.sendReset == resetQueued && budget >= maxResetFrameSize {
				t.sendReset, t.firstResetPN = resetSent, s.next
				return segment{kind: 4, stream: uint8(j), offset: t.sent}
			}
			if t.stopSending == resetQueued && budget >= maxResetFrameSize {
				t.stopSending = resetSent
				return segment{kind: 5, stream: uint8(j)}
			}
			if t.windowUpdate.blocked && !t.finReceived && !t.recvReset && t.stopSending == resetNone {
				c.refreshStreamLimit(t)
			}
			if t.advertiseLimit {
				t.advertiseLimit = false
				t.maxStreamDataSent = t.localLimit
				return segment{kind: 0x11, stream: uint8(j), offset: t.localLimit}
			}
		}
		if p := c.nextStreamSegment(budget); p.kind != 0 {
			return p
		}
	}
	if probing {
		if s.cryptoProbeFrom != 0 && (i != 0 || !c.server || c.probes[1] == 0) {
			// Both datagrams can recover a short flight when the second
			// probe has no fresh data or other frames to carry.
			s.cryptoProbeFrom = 0
			if p := s.nextCrypto(true, int(budget)); p.kind != 0 {
				return p
			}
		}
		return segment{kind: 1}
	}
	return segment{}
}

// Start each PTO round at the oldest outstanding retransmittable frame.
// Advance to another packet for the second probe and wrap if necessary.
func (c *Conn) nextOutstandingProbe(s *space, budget uint64) segment {
	var oldest segment
	var oldestPN uint64
	for _, packet := range s.sent[:s.active] {
		if packet.size == 0 || packet.body.kind == 6 {
			continue
		}
		p := c.pendingSegment(packet.body)
		if p.kind == 0 && s.earlyStreams != nil {
			for _, extra := range s.earlyStreams[packet.pn] {
				if p = c.pendingSegment(extra); p.kind != 0 {
					break
				}
			}
		}
		if p.kind == 0 || p.kind == newConnectionIDFrame && budget < maxNewClientCIDFrameSize {
			continue
		}
		if packet.pn >= s.probeCursor {
			s.probeCursor = packet.pn + 1
			return fitSegment(p, budget)
		}
		if oldest.kind == 0 {
			oldest, oldestPN = p, packet.pn
		}
	}
	if oldest.kind != 0 {
		s.probeCursor = oldestPN + 1
	}
	return fitSegment(oldest, budget)
}

func (c *Conn) nextStreamSegment(budget uint64) segment {
	for k := range c.streams {
		j := (c.streamCursor + k) % len(c.streams)
		t := &c.streams[j]
		if !t.opened || t.finSent || t.sendReset != resetNone || (t.id&2 == 0 && !c.server && t.id/4 >= c.peerBidi) {
			continue
		}
		limit := min(t.write, c.streamSendLimit(t))
		n := min(budget-19, limit-t.sent, c.peerData-c.dataSent)
		fin := t.finish && t.sent+n == t.write
		if n == 0 && !fin {
			continue
		}
		p := segment{kind: 8, stream: uint8(j), offset: t.sent, length: uint16(n), fin: fin}
		t.sent += n
		c.dataSent += n
		t.finSent = fin
		c.streamCursor = (j + 1) % len(c.streams)
		return p
	}
	return segment{}
}

func (c *Conn) pendingSegment(p segment) segment {
	switch p.kind {
	case 1, pmtuPing:
		return segment{}
	case 0x17:
		if p.offset != c.peerUni {
			return segment{}
		}
	case 0x16:
		if p.offset != c.peerBidi {
			return segment{}
		}
	case newConnectionIDFrame:
		if c.clientCID(p.offset) == nil {
			return segment{}
		}
	case retireConnectionIDFrame:
		if !c.peerCIDs.retirementPending(p) {
			return segment{}
		}
	case 8:
		// A duplicate transmission can reference bytes already released
		// from the send ring or acknowledged out of order.
		s := &c.streams[p.stream]
		end := p.offset + uint64(p.length)
		for _, acked := range s.acked.a[:s.acked.n] {
			if p.offset < acked.end {
				if p.offset >= acked.start {
					p.offset = min(end, acked.end)
				}
				break
			}
		}
		p.length = uint16(end - p.offset)
		p.fin = p.fin && !s.finAcked
		if p.length == 0 && !p.fin {
			return segment{}
		}
	}
	return p
}

func fitSegment(p segment, budget uint64) segment {
	if p.kind == 8 && uint64(p.length) > budget-19 {
		p.length = uint16(budget - 19)
		p.fin = false
	}
	return p
}

func (c *Conn) appendSegment(i int, b []byte, p segment) []byte {
	switch p.kind {
	case 0:
		return b
	case 4:
		s := &c.streams[p.stream]
		b = varint(append(b, p.kind), s.id)
		b = varint(b, s.sendResetCode)
		return varint(b, p.offset)
	case 5:
		s := &c.streams[p.stream]
		return varint(varint(append(b, p.kind), s.id), s.stopCode)
	case 6:
		b = append(b, 6)
		b = varint(b, p.offset)
		b = varint(b, uint64(p.length))
		return append(b, c.spaces[i].cryptoOut[p.offset:p.offset+uint64(p.length)]...)
	case 8:
		s := &c.streams[p.stream]
		typ := byte(0xe)
		if p.fin {
			typ |= 1
		}
		b = append(b, typ)
		b = varint(b, s.id)
		b = varint(b, p.offset)
		b = varint(b, uint64(p.length))
		start := len(b)
		b = b[:start+int(p.length)]
		ringRead(b[start:], s.out, p.offset)
		return b
	case newConnectionIDFrame:
		entry := c.clientCID(p.offset)
		b = varint(append(b, p.kind), p.offset)
		b = append(varint(b, entry.retirePrior), byte(len(entry.id)))
		b = append(b, entry.id[:]...)
		return append(b, entry.token[:]...)
	case 0x10, 0x12, 0x13, 0x16, 0x17, retireConnectionIDFrame:
		return varint(append(b, p.kind), p.offset)
	case 0x11:
		b = varint(append(b, p.kind), c.streams[p.stream].id)
		return varint(b, p.offset)
	default:
		return append(b, p.kind)
	}
}

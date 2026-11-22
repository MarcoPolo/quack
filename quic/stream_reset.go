package quic

const maxResetFrameSize = 1 + 3*8

type streamSendReset uint8

const (
	resetNone streamSendReset = iota
	resetQueued
	resetSent
	resetAcked
)

// StreamReset reports a peer reset or local StopStream on the receive side
// and its application error code. It reports the receive error once. Observing it
// allows the stream to retire once the send side is also finished. The
// sending result reports whether the local send side is being reset or
// has already been reset, while the stream is still active.
func (c *Conn) StreamReset(id uint64) (code uint64, received, sending bool) {
	s := c.streamFor(id)
	if c.close.state != Active || s == nil {
		return 0, false, false
	}
	sending = s.sendReset != resetNone
	if s.stopSending != resetNone && !s.stopReported {
		code, received = s.stopCode, true
		s.stopReported = true
		s.resetRead = s.recvReset
		c.retireStream(s)
	} else if s.recvReset && !s.resetRead {
		code, received = s.recvResetCode, true
		s.resetRead = true
		c.retireStream(s)
	}
	return code, received, sending
}

// ResetStream aborts the send side of an active stream after the handshake
// is ready. It discards pending writes and queues RESET_STREAM with code.
// A reset already queued or a fully acknowledged send side is left alone.
func (c *Conn) ResetStream(id, code uint64) error {
	s := c.streamFor(id)
	if c.close.state != Active || !c.ready || s == nil || !c.canWrite(id) || code > maxOffset {
		return ErrStream
	}
	c.resetSend(s, code)
	return nil
}

// StopStream discards the receive side of id and asks the peer to stop
// transmitting with STOP_SENDING. The stream still accounts for flow control
// until the peer sends a FIN or RESET_STREAM.
func (c *Conn) StopStream(id, code uint64) error {
	s := c.streamFor(id)
	if c.close.state != Active || !c.ready || s == nil || !c.canRead(id) || code > maxOffset {
		return ErrStream
	}
	if s.stopSending != resetNone || s.recvReset || s.finRead {
		return nil
	}
	s.stopSending, s.stopCode = resetQueued, code
	s.advertiseLimit = false
	c.clearStreamSegments(s, 0x11)
	c.discardStoppedStream(s)
	return nil
}

func (c *Conn) discardStoppedStream(s *stream) {
	c.consumeData(s.recvHigh - s.read)
	s.read = s.recvHigh
	if s.finReceived {
		s.finRead = true
		s.stopSending = resetAcked
		c.clearStreamSegments(s, 5)
		c.retireStream(s)
	}
}

func (s *stream) sendDone() bool {
	return s.sendReset == resetAcked ||
		s.sendReset == resetNone && s.finAcked && s.acked.contiguous() == s.write
}

func (c *Conn) resetSend(s *stream, code uint64) {
	if s.sendReset != resetNone || s.sendDone() {
		return
	}
	s.sendReset, s.sendResetCode = resetQueued, code
	c.clearStreamSegments(s, 8)
}

func (c *Conn) acknowledgeReset(slot uint8, pn uint64) {
	s := &c.streams[slot]
	// A late ACK can refer to a reset for a previous occupant of this slot.
	if s.sendReset != resetSent || pn < s.firstResetPN {
		return
	}
	s.sendReset = resetAcked
	c.clearStreamSegments(s, 4)
	c.retireStream(s)
}

func (c *Conn) streamForFrame(id, end uint64, stop bool) (*stream, error) {
	if (stop && !c.canWrite(id)) || (!stop && !c.canRead(id)) {
		return nil, errStreamState
	}
	if s := c.streamFor(id); s != nil {
		return s, nil
	}
	if id%4 == 0 && c.retired.contains(id/4) {
		return nil, nil
	}
	if c.localStream(id) {
		if id&2 != 0 && id/4 < c.nextUni {
			return nil, nil
		}
		return nil, errStreamState
	}
	limit, window := c.maxBidiSent, c.streamWindow
	if id&2 != 0 {
		if c.retiredUni.contains(id / 4) {
			return nil, nil
		}
		limit, window = c.maxUniSent, c.uniWindow()
	}
	if id/4 >= limit {
		return nil, errStreamLimit
	}
	if end > window {
		return nil, errFlowControl
	}
	s := c.initStream(id)
	if s == nil {
		return nil, errInternal
	}
	return s, nil
}

func (c *Conn) resetReceive(s *stream, code, final uint64) error {
	if final < s.recvHigh || (s.finReceived || s.recvReset) && final != s.final {
		return errFinalSize
	}
	delta := final - s.recvHigh
	if final > s.maxStreamDataSent || delta > c.maxDataSent-c.recvTotal {
		return errFlowControl
	}
	if s.recvReset || s.finRead {
		return nil
	}
	c.recvTotal += delta
	s.recvHigh, s.final, s.recvReset, s.recvResetCode = final, final, true, code
	s.recv.n = 0
	s.advertiseLimit = false
	c.clearStreamSegments(s, 0x11)
	if s.stopSending != resetNone {
		s.stopSending, s.resetRead = resetAcked, s.stopReported
		c.clearStreamSegments(s, 5)
	}
	if unread := final - s.read; unread != 0 {
		c.consumeData(unread)
	}
	c.retireStream(s)
	return nil
}

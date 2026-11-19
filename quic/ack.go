package quic

func (s *space) scheduleACK(now Time, immediate bool) {
	if s.ack {
		return
	}
	if immediate || s.ackCount != 0 {
		s.ack = true
		return
	}
	s.ackCount = 1
	s.ackAt = now + localMaxAckDelay
}

func (c *Conn) shouldElicitACK(s *space) bool {
	// RFC 9000 §13.2.4. Elicit an ACK after a run of standalone ACKs.
	// Leave feedback for peer PINGs alone to avoid ACK+PING loops.
	rtt := c.srtt
	if rtt == 0 {
		rtt = initialRTT
	}
	return s.ackOnlySent && s.ackHasNonPing && c.now-s.lastEliciting >= rtt
}

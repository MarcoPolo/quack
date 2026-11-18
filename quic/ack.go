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

package quic

// receiveWindowUpdate measures the interval between consumption-driven updates.
type receiveWindowUpdate struct {
	at      Time
	started bool
	blocked bool
}

func (u *receiveWindowUpdate) grow(now, srtt Time, window, maximum uint64) uint64 {
	if window >= maximum {
		return window
	}
	if u.started && srtt > 0 && (now-u.at)/2 < srtt {
		window = min(2*window, maximum)
	}
	u.at, u.started = now, true
	return window
}

// Return consumed credit early when the peer reports that it is blocked.
// A gap can keep the application below the normal half-window threshold
// even as the sender queues data up to the advertised limit (RFC 9000 §4.2).
func (u *receiveWindowUpdate) advance(now, srtt Time, consumed, maximum uint64, window, limit *uint64) bool {
	if *limit == maxOffset {
		return false
	}
	if consumed+*window/2 >= *limit {
		*window = u.grow(now, srtt, *window, maximum)
	} else if !u.blocked || consumed+*window <= *limit {
		return false
	}
	*limit = min(maxOffset, consumed+*window)
	u.blocked = false
	return true
}

func (c *Conn) refreshDataLimit() {
	if c.connWindowUpdate.advance(c.now, c.srtt, c.consumed, c.maxConnWindow, &c.currentConnWindow, &c.localData) {
		c.advertiseData = true
	}
}

func (c *Conn) streamSendLimit(s *stream) uint64 {
	initial := c.peerStream
	if s.id&2 != 0 {
		initial = c.peerUniData
	}
	return max(initial, s.peerLimit)
}

func (c *Conn) refreshStreamLimit(s *stream) {
	if s.windowUpdate.advance(c.now, c.srtt, s.read, min(c.maxStreamWindow, uint64(len(s.in))), &s.window, &s.localLimit) {
		s.advertiseLimit = true
	}
}

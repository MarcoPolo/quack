package quic

// receiveWindowUpdate measures the interval between consumption-driven updates.
type receiveWindowUpdate struct {
	at      Time
	started bool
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

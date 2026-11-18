package quic

// Pace at 1.25 * cwnd / SRTT (RFC 9002 section 7.7). Refill a byte
// budget once per Send call and cap saved credit at one socket batch.
const pacingQuantum Time = 1e6

type pacer struct {
	at, next Time
	credit   int
	started  bool
}

func (p *pacer) budget(now, srtt Time, cwnd, mtu int) int {
	rate := int64(cwnd) * 5
	if int64(min(mtu, DatagramSize))*4*int64(srtt) <= rate*int64(pacingQuantum) {
		// Below a quantum per standard datagram, let the window and
		// ACK clock regulate sends. Keep the rate threshold stable
		// when PMTU discovery enables jumbo datagrams.
		p.started, p.next = false, 0
		return -1
	}
	if p.started && now < p.next {
		return 0
	}
	burst := pacingBurst(mtu)
	if !p.started {
		p.credit = burst
		p.started = true
	} else if elapsed := now - p.at; elapsed > 0 {
		// Bound the elapsed-time product by checking the time to refill.
		refill := (int64(burst)*4*int64(srtt) + rate - 1) / rate
		if int64(elapsed) >= refill {
			p.credit = burst
		} else if gained := int(int64(elapsed) * rate / (4 * int64(srtt))); gained > 0 {
			p.credit = min(burst, p.credit+gained)
		} else {
			return p.credit
		}
	}
	p.at = now
	return p.credit
}

func (p *pacer) sent(now, srtt Time, cwnd, mtu, size int, blocked bool) {
	p.credit = max(0, p.credit-size)
	if blocked && now >= p.next {
		burst := pacingBurst(mtu)
		// Refill enough to send a batch when the window permits it.
		target := min(burst, max(mtu, cwnd/4))
		missing := int64(max(1, target-p.credit))
		rate := int64(cwnd) * 5
		wait := Time((missing*4*int64(srtt) + rate - 1) / rate)
		p.next = now + max(pacingQuantum, wait)
	}
}

func pacingBurst(mtu int) int { return min(32, 65507/mtu) * mtu }

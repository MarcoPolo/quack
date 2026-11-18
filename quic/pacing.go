package quic

// MaxPacingBurst caps the number of datagrams in a paced burst.
const MaxPacingBurst = 10

// The pacer groups packets scheduled within this interval to amortize timer
// and socket overhead. At low rates it sends one packet per pacing interval.
const pacingQuantum Time = 250e3

type pacer struct {
	next, burstAt Time
	left          int
	started       bool
}

func (p *pacer) ready(now Time) bool {
	return !p.started || now >= p.next || now == p.burstAt && p.left > 0
}

func (p *pacer) sent(now, srtt Time, cwnd, mtu, size int) {
	// RFC 9002 section 7.7 recommends 1.25 * cwnd / SRTT.
	nsPerByte := float64(srtt) / (1.25 * float64(cwnd))
	if !p.started || now >= p.next {
		p.left = 1 + int(float64(pacingQuantum)/(nsPerByte*float64(mtu)))
		if !p.started {
			p.left = initialCwnd(mtu) / mtu
		}
		p.left = min(MaxPacingBurst, p.left)
		p.next, p.burstAt, p.started = now, now, true
	}
	p.left--
	p.next += max(1, Time(nsPerByte*float64(size)+0.5))
}

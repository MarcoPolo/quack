package quic

import "math"

func (c *Conn) discard(i int) {
	s := &c.spaces[i]
	if s.discarded {
		return
	}
	s.discarded = true
	for j := range s.sent {
		c.inFlight -= s.sent[j].size
	}
	clear(s.sent[:])
	c.ptoCount = 0
	if c.probeSpace == i {
		c.probe = 0
	}
}
func (c *Conn) acknowledge(i int, r *reader, ecn bool) error {
	s := &c.spaces[i]
	largest, delay, count, span := r.v(), r.v(), r.v(), r.v()
	if r.bad || largest >= s.next || span > largest || count > uint64(len(r.b)/2) {
		return ErrProtocol
	}
	end, start := largest+1, largest-span
	var sample Time
	var haveSample, acked bool
	for {
		for j := range s.sent {
			p := &s.sent[j]
			if p.size == 0 || p.pn < start || p.pn >= end {
				continue
			}
			if p.pn == largest && largest+1 > s.largestAck {
				sample = max(1, c.now-p.time)
				haveSample = true
			}
			c.inFlight -= p.size
			c.grow(p)
			p.size = 0
			acked = true
		}
		if count == 0 {
			break
		}
		gap, length := r.v(), r.v()
		if r.bad || gap+2 > start || length >= start-gap-1 {
			return ErrProtocol
		}
		end = start - gap - 1
		start = end - length - 1
		count--
	}
	if ecn {
		r.v()
		r.v()
		r.v()
	}
	if r.bad {
		return ErrProtocol
	}
	s.largestAck = max(s.largestAck, largest+1)
	if haveSample {
		c.updateRTT(i, sample, delay)
	}
	if acked && c.validated {
		c.ptoCount = 0
	}
	c.detectLoss(i)
	return nil
}
func (c *Conn) updateRTT(i int, sample Time, delay uint64) {
	c.latestRTT = sample
	if c.srtt == 0 {
		c.minRTT = sample
		c.srtt = sample
		c.rttvar = sample / 2
		return
	}
	c.minRTT = min(c.minRTT, sample)
	if i == 2 && c.confirmed {
		// Bound before shifting so malformed peer values cannot overflow.
		d := Time(min(delay, uint64(c.maxAckDelay)/1000)) << c.ackExponent
		d = min(c.maxAckDelay, d*1000)
		if sample-c.minRTT >= d {
			sample -= d
		}
	}
	diff := c.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	c.rttvar = (3*c.rttvar + diff) / 4
	c.srtt = (7*c.srtt + sample) / 8
}
func (c *Conn) grow(p *sentPacket) {
	if p.time <= c.recoveryStart {
		return
	}
	if c.cwnd < c.ssthresh {
		c.cwnd += p.size
		return
	}
	w := float64(c.cwnd) / DatagramSize
	if c.cubicEpoch < 0 {
		c.cubicEpoch = c.now
		c.cubicOrigin = max(w, c.cubicMax)
		c.cubicK = math.Cbrt((c.cubicOrigin - w) / 0.4)
		c.renoWindow = w
	}
	acked := float64(p.size) / DatagramSize
	c.renoWindow += (3 * 0.3 / 1.7) * acked / c.renoWindow
	t := float64(c.now-c.cubicEpoch+c.srtt)/1e9 - c.cubicK
	target := c.cubicOrigin + 0.4*t*t*t
	increase := max(target-w, c.renoWindow-w)
	if increase > 0 {
		c.cwnd += max(1, int(min(increase, w/2)*float64(p.size)/w))
	}
}
func (c *Conn) reduce(p *sentPacket) {
	if p.time <= c.recoveryStart {
		return
	}
	w := float64(c.cwnd) / DatagramSize
	if w < c.cubicMax {
		c.cubicMax = w * 0.85
	} else {
		c.cubicMax = w
	}
	c.cwnd = max(2*DatagramSize, c.cwnd*7/10)
	c.ssthresh = c.cwnd
	c.recoveryStart = c.now
	c.cubicEpoch = -1
}
func (c *Conn) lossDelay() Time { return max(1e6, max(c.srtt, c.latestRTT)*9/8) }
func (c *Conn) detectLoss(i int) {
	s := &c.spaces[i]
	delay := c.lossDelay()
	for j := range s.sent {
		p := &s.sent[j]
		if p.size == 0 || p.pn+1 >= s.largestAck {
			continue
		}
		if s.largestAck-(p.pn+1) < 3 && c.now-p.time < delay {
			continue
		}
		c.reduce(p)
		c.inFlight -= p.size
		if p.body.kind != 1 {
			if s.retries == len(s.retry) {
				c.err = ErrProtocol
				return
			}
			s.retry[s.retries] = p.body
			s.retries++
		}
		p.size = 0
	}
}
func (c *Conn) deadline() (Time, int, bool) {
	if c.err != nil {
		return Never, 0, false
	}
	loss, pto := Never, Never
	lossSpace, ptoSpace := 0, 0
	srtt, rttvar := c.srtt, c.rttvar
	if srtt == 0 {
		srtt = 333e6
		rttvar = srtt / 2
	}
	for i := range c.spaces {
		s := &c.spaces[i]
		if s.discarded {
			continue
		}
		last := Time(-1)
		for j := range s.sent {
			p := &s.sent[j]
			if p.size == 0 {
				continue
			}
			last = max(last, p.time)
			if t := p.time + c.lossDelay(); p.pn+1 < s.largestAck && t < loss {
				loss = t
				lossSpace = i
			}
		}
		if last < 0 || (i == 2 && !c.confirmed) {
			continue
		}
		period := srtt + max(4*rttvar, 1e6)
		if i == 2 {
			period += c.maxAckDelay
		}
		if t := last + (period << min(c.ptoCount, 16)); t < pto {
			pto = t
			ptoSpace = i
		}
	}
	if loss != Never {
		return loss, lossSpace, true
	}
	return pto, ptoSpace, false
}
func (c *Conn) NextTimeout() Time { deadline, _, _ := c.deadline(); return deadline }
func (c *Conn) HandleTimeout(now Time) {
	c.now = now
	t, i, loss := c.deadline()
	if now < t || t == Never {
		return
	}
	if loss {
		c.detectLoss(i)
		return
	}
	c.ptoCount++
	c.probeSpace = i
	c.probe = 2
}

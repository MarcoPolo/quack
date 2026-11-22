package quic

import "math"

const (
	initialRTT         Time = 333e6
	packetThreshold         = 3
	maxPacketThreshold      = 12
	timeThreshold           = 9 // Eighths of an RTT.
	maxTimeThreshold        = 16
)

// RecoveryStats reports cumulative loss-recovery events for a connection.
type RecoveryStats struct {
	SpuriousLosses   uint64 `json:"spurious_losses"`
	CongestionEvents uint64 `json:"congestion_events"` // Multiplicative window reductions.
	CongestionUndos  uint64 `json:"congestion_undos"`
}

// RecoveryStats returns the connection's current recovery counters.
func (c *Conn) RecoveryStats() RecoveryStats { return c.recoveryStats }

type cubicState struct {
	cwnd, ssthresh                      int
	recoveryStart, cubicEpoch           Time
	cubicMax, cubicOrigin, cubicK       float64
	cubicPrior, cubicCredit, renoWindow float64
}

type congestionUndo struct {
	prior   cubicState
	event   uint32 // Zero when there is no eligible reduction.
	pending int
}

func initialCwnd(payload int) int { return min(10*payload, max(14720, 2*payload)) }

func (c *Conn) discard(i int) {
	s := &c.spaces[i]
	if s.discarded {
		return
	}
	s.discarded = true
	if q := c.deferred; q != nil {
		for j := q.count - 1; j >= 0; j-- {
			if q.packets[j].space == i {
				q.remove(j)
			}
		}
		if q.count == 0 && c.ready {
			c.deferred = nil
		}
	}
	for j := range s.sent[:s.active] {
		c.inFlight -= s.sent[j].size
	}
	s.active = 0
	if i == 0 && !c.server && c.ptoCount != 0 && c.srtt > initialRTT && 0 < c.latestRTT && c.latestRTT <= initialRTT {
		// Peers can hold Initial ACKs until they reassemble ClientHello.
		// After Initial PTOs, a fresh short RTT can coexist with a very
		// large smoothed RTT and variance from ACKs of earlier flights.
		// Seed recovery for the new keys with the latest measurement.
		c.srtt, c.rttvar = c.latestRTT, c.latestRTT/2
	}
	// RFC 9002 §6.2.2 and Appendix A.11. deadline recomputes the
	// timer from the remaining packet spaces after the discard.
	c.ptoCount = 0
	c.probes[i] = 0
	c.antiDeadlockStart = c.now
}
func (c *Conn) acknowledge(i int, r *reader, ecn bool) error {
	s := &c.spaces[i]
	largest, delay, count, span := r.v(), r.v(), r.v(), r.v()
	if r.bad || span > largest || count > uint64(len(r.b)/2) {
		return errFrameEncoding
	}
	if largest >= s.next {
		return ErrProtocol
	}
	end, start := largest+1, largest-span
	var sample Time
	var haveSample, acked, newlyAcked, newlyAckedEliciting bool
	var ackThrough uint64
	undoReady := false
	if largest+1 > s.largestAck && largest >= s.historyFloor && (i != 2 || largest >= c.path.recoveryPN) {
		sample = max(1, c.now-s.previous(largest).time)
		haveSample = true
	}
	for {
		for pn := max(start, s.historyFloor, s.ackedThrough); pn < end; pn++ {
			p := s.previous(pn)
			ackThrough = max(ackThrough, p.ackThrough)
			if p.status != packetAcked {
				newlyAcked = true
				newlyAckedEliciting = newlyAckedEliciting || p.eliciting
				if p.crypto.length != 0 {
					s.acknowledgeCrypto(uint64(p.crypto.offset), uint64(p.crypto.length))
				}
				if i == 2 && p.resetStream != 0 {
					c.acknowledgeReset(p.resetStream-1, pn)
				}
				if i == 2 && p.retirePeerCID != 0 {
					c.peerCIDs.ackRetirement(p.retirePeerCID-1, pn)
				}
			}
			if p.status == packetLost {
				c.recoveryStats.SpuriousLosses++
				if p.lossEvent != 0 && p.lossEvent == c.undo.event {
					c.undo.pending--
					undoReady = c.undo.pending == 0
				}
				if i != 2 || pn >= c.path.recoveryPN {
					distance := max(largest+1, s.largestAck) - (pn + 1)
					c.adaptReordering(s, p, distance)
				}
			}
			p.status = packetAcked
		}
		if start <= s.ackedThrough {
			s.ackedThrough = max(s.ackedThrough, end)
		}
		for j := range s.sent[:s.active] {
			p := &s.sent[j]
			if p.pn >= end {
				break
			}
			if p.size == 0 || p.pn < start {
				continue
			}
			c.inFlight -= p.size
			if i == 2 && c.mtu.size != 0 {
				c.pmtuACK(p)
			}
			if p.body.kind != pmtuPing {
				c.grow(p)
			}
			if p.body.kind == 8 && !c.acknowledgeStream(p.body) {
				return errInternal
			}
			if p.body.kind == 4 {
				// An outstanding packet can outlive its history entry.
				c.acknowledgeReset(p.body.stream, p.pn)
			}
			if p.body.kind == 5 {
				t := &c.streams[p.body.stream]
				t.stopSending = resetAcked
				c.clearStreamSegments(t, 5)
			}
			if p.body.kind == retireConnectionIDFrame {
				c.peerCIDs.ackRetirement(p.body.stream, p.pn)
			}
			if s.earlyStreams != nil {
				for _, b := range s.takeEarlyStreams(p.pn) {
					if b.kind == 8 && !c.acknowledgeStream(b) {
						return errInternal
					}
				}
			}
			// The sent queue can outlive an entry in the history ring.
			if p.pn < s.historyFloor && p.body.kind == 6 {
				b := p.body
				s.acknowledgeCrypto(b.offset, uint64(b.length))
			}
			p.size = 0
			acked = true
		}
		if count == 0 {
			break
		}
		gap, length := r.v(), r.v()
		if r.bad || gap+2 > start || length >= start-gap-1 {
			return errFrameEncoding
		}
		end = start - gap - 1
		start = end - length - 1
		count--
	}
	ceIncreased := false
	if ecn {
		r.v()
		r.v()
		ce := r.v()
		if !r.bad && ce > s.reportedCE {
			s.reportedCE = ce
			ceIncreased = true
		}
	}
	if r.bad {
		return errFrameEncoding
	}
	s.compactSent()
	if ackThrough > s.oldestPN {
		s.oldestPN = ackThrough
		s.recv.discardBefore(ackThrough)
		if s.largestEliciting <= s.oldestPN {
			s.ack, s.ackCount, s.ackHasNonPing = false, 0, false
		}
	}
	s.largestAck = max(s.largestAck, largest+1)
	if !c.server && i == 1 {
		c.peerValidated = true
	}
	if haveSample && (acked || newlyAckedEliciting) {
		c.updateRTT(i, sample, delay)
	}
	if acked && c.peerValidated {
		c.ptoCount = 0
	}
	if c.awaitingPeerValidation() && (acked || newlyAcked) {
		c.antiDeadlockStart = c.now
	}
	if stats := c.senderStats; stats != nil {
		stats.PeakCwnd = max(stats.PeakCwnd, c.cwnd)
	}
	c.detectLoss(i)
	if ceIncreased {
		// We send Not-ECT. Treat reported CE as a veto on undo, including
		// for losses detected by this ACK.
		c.undo.event = 0
	} else if undoReady {
		// This ACK can also expose further losses in the same recovery
		// period or start a new one. Process those before restoring.
		c.undoCongestion()
	}
	return nil
}

func (c *Conn) acknowledgeStream(p segment) bool {
	s := &c.streams[p.stream]
	if !s.acked.add(p.offset, p.offset+uint64(p.length)) {
		return false
	}
	s.finAcked = s.finAcked || p.fin
	c.retireStream(s)
	return true
}
func (c *Conn) updateRTT(i int, sample Time, delay uint64) {
	c.latestRTT = sample
	if c.srtt == 0 {
		c.minRTT = sample
		c.srtt = sample
		c.rttvar = sample / 2
		return
	}
	if c.minRTT == 0 {
		c.minRTT = sample
	} else {
		c.minRTT = min(c.minRTT, sample)
	}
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
	w := float64(c.cwnd) / float64(c.MaxUDPPayloadSize())
	if c.cubicEpoch < 0 {
		c.cubicEpoch = c.now
		c.cubicOrigin = max(w, c.cubicMax)
		c.cubicK = math.Cbrt((c.cubicOrigin - w) / 0.4)
		c.renoWindow = w
	}
	acked := float64(p.size) / float64(c.MaxUDPPayloadSize())
	alpha := 3 * 0.3 / 1.7
	if c.renoWindow >= c.cubicPrior {
		alpha = 1
	}
	c.renoWindow += alpha * acked / w
	t := float64(c.now-c.cubicEpoch)/1e9 - c.cubicK
	cubic := c.cubicOrigin + 0.4*t*t*t
	if cubic < c.renoWindow {
		c.cwnd = max(c.cwnd, int(c.renoWindow*float64(c.MaxUDPPayloadSize())))
		return
	}
	t += float64(c.srtt) / 1e9
	target := min(1.5*w, max(w, c.cubicOrigin+0.4*t*t*t))
	c.cubicCredit += (target - w) * float64(p.size) / w
	increment := int(c.cubicCredit)
	c.cwnd += increment
	c.cubicCredit -= float64(increment)
}
func (c *Conn) reduce(p *sentPacket) {
	if p.time <= c.recoveryStart {
		return
	}
	c.recoveryStats.CongestionEvents++
	c.undo.event = 0
	// Keep event tags within the existing history entry. A tag is never reused.
	if event := c.recoveryStats.CongestionEvents; event <= math.MaxUint32 {
		c.undo = congestionUndo{prior: c.cubicState, event: uint32(event)}
	}
	w := float64(c.cwnd) / float64(c.MaxUDPPayloadSize())
	if w < c.cubicMax {
		c.cubicMax = w * 0.85
	} else {
		c.cubicMax = w
	}
	c.cwnd = max(2*c.MaxUDPPayloadSize(), c.cwnd*7/10)
	c.ssthresh = c.cwnd
	c.recoveryStart = c.now
	c.cubicEpoch = -1
	c.cubicPrior = w
	c.cubicCredit = 0
}

func (c *Conn) undoCongestion() {
	u := &c.undo
	if u.event == 0 || u.pending != 0 {
		return
	}
	u.event = 0
	if c.cwnd < u.prior.cwnd {
		c.cubicState = u.prior
		c.recoveryStats.CongestionUndos++
	}
}

// Leave room for the original packet to arrive at the observed distance.
// The caps cover modest reordering while bounding the wait for a real loss.
func (c *Conn) adaptReordering(s *space, p *packetHistory, distance uint64) {
	if stats := c.senderStats; stats != nil {
		stats.MaxReorderingDistance = max(stats.MaxReorderingDistance, distance)
	}
	threshold := min(max(distance+1, packetThreshold), maxPacketThreshold)
	s.reordering.packets = max(s.reordering.packets, uint8(threshold-packetThreshold))
	rtt := max(c.srtt, c.latestRTT)
	if p.timeThresholdLoss && rtt > 0 {
		age := min(c.now-p.time, 2*rtt)
		factor := min(max(8*age/rtt+1, timeThreshold), maxTimeThreshold)
		s.reordering.time = max(s.reordering.time, uint8(factor-timeThreshold))
	}
}

func (c *Conn) lossDelay(s *space) Time {
	return max(1e6, max(c.srtt, c.latestRTT)*(timeThreshold+Time(s.reordering.time))/8)
}
func (s *space) compactSent() {
	n := 0
	for _, p := range s.sent[:s.active] {
		if p.size != 0 {
			s.sent[n] = p
			n++
		}
	}
	s.active = n
}
func (s *space) previous(pn uint64) *packetHistory {
	return &s.history[pn%uint64(len(s.history))]
}
func (c *Conn) detectLoss(i int) {
	s := &c.spaces[i]
	if s.active == 0 || s.sent[0].pn+1 >= s.largestAck {
		return
	}
	delay := c.lossDelay(s)
	threshold := packetThreshold + uint64(s.reordering.packets)
	anyLost, blackHole := false, false
	for j := range s.sent[:s.active] {
		p := &s.sent[j]
		if p.pn+1 >= s.largestAck {
			break
		}
		if p.size == 0 {
			continue
		}
		byTime := c.now-p.time >= delay
		if s.largestAck-(p.pn+1) < threshold && !byTime {
			continue
		}
		if p.body.kind == pmtuPing {
			c.pmtuFailed(p)
			c.inFlight -= p.size
			p.size = 0
			continue
		}
		if stats := c.senderStats; stats != nil {
			stats.PacketsLost++
			if byTime {
				stats.TimeThresholdLosses++
			}
		}
		c.reduce(p)
		if i == 2 && c.largePMTUPacket(p) && p.pn+1 > c.mtu.lastLargeACK {
			c.mtu.largeLosses++
			blackHole = c.mtu.largeLosses >= 3
		}
		if p.pn >= s.historyFloor {
			h := s.previous(p.pn)
			h.status, h.timeThresholdLoss = packetLost, byTime
			if c.undo.event != 0 {
				h.lossEvent = c.undo.event
				c.undo.pending++
			}
			anyLost = true
		} else {
			// The original ACK can no longer prove this loss spurious.
			c.undo.event = 0
		}
		c.inFlight -= p.size
		if p.body.kind == retireConnectionIDFrame {
			c.peerCIDs.lostRetirement(p.body, p.pn)
		} else if !s.queuePacketRetries(p) {
			c.err = errInternal
			c.startClose(uint64(errInternal), 0, false, "retransmission queue full")
			return
		}
		if stats := c.senderStats; stats != nil {
			stats.PeakRetransmissionQueue = max(stats.PeakRetransmissionQueue, s.retries)
		}
		p.size = 0
	}
	s.compactSent()
	if blackHole {
		c.resetPMTU()
	}
	if anyLost {
		c.persistentCongestion(s)
	}
}

func (s *space) queuePacketRetries(p *sentPacket) bool {
	if !s.queueRetry(p.body) {
		return false
	}
	if s.earlyStreams != nil {
		for _, b := range s.takeEarlyStreams(p.pn) {
			if !s.queueRetry(b) {
				return false
			}
		}
	}
	return true
}

func (s *space) takeEarlyStreams(pn uint64) earlyStreamSegments {
	extra := s.earlyStreams[pn]
	delete(s.earlyStreams, pn)
	if len(s.earlyStreams) == 0 {
		s.earlyStreams = nil
	}
	return extra
}

func (s *space) queueRetry(b segment) bool {
	if b.kind <= 1 {
		return true
	}
	if b.kind == 6 {
		s.retryCrypto(b.offset, uint64(b.length))
		return true
	}
	if s.retries == len(s.retry) {
		return false
	}
	s.retry[s.retries] = b
	s.retries++
	return true
}

// Track loss across ACKs. RFC 9002 permits evaluating one packet
// number space at a time. ACK-only packets can break a lost run.
func (c *Conn) persistentCongestion(s *space) {
	var first Time
	haveFirst := false
	threshold := 3 * c.ptoPeriod(2)
	for pn := max(s.historyFloor, s.persistentEnd); pn < s.largestAck; pn++ {
		p := s.previous(pn)
		if p.status == packetAcked {
			haveFirst = false
			continue
		}
		if p.status != packetLost || !p.rttKnown {
			continue
		}
		if !haveFirst {
			first = p.time
			haveFirst = true
		} else if p.time-first > threshold {
			// Persistent congestion supersedes the ordinary reduction.
			c.undo.event = 0
			c.cwnd = 2 * c.MaxUDPPayloadSize()
			c.cubicEpoch = -1
			c.cubicCredit = 0
			c.minRTT = 0
			c.recoveryStart = c.now
			s.persistentEnd = pn + 1
			haveFirst = false
		}
	}
}
func (c *Conn) ptoPeriod(i int) Time {
	srtt, rttvar := c.srtt, c.rttvar
	if srtt == 0 {
		srtt, rttvar = initialRTT, initialRTT/2
	}
	period := srtt + max(4*rttvar, 1e6)
	if i == 2 {
		period += c.maxAckDelay
	}
	return period
}

func (c *Conn) livenessTimeout() Time {
	if c.server || !c.confirmed || c.inFlight != 0 || c.now >= c.idleAt {
		return Never
	}
	// RFC 9000 §10.1.2. A client waiting for a response may have no
	// outstanding packets to arm recovery if the server stops reaching it.
	for i := range c.streams {
		s := &c.streams[i]
		if s.opened && !s.recvReset && (s.sent != 0 || s.finSent || s.sendReset != resetNone) &&
			(!s.finReceived || s.recv.contiguous() < s.final) {
			return max(c.lastReceive, c.spaces[2].lastEliciting) + c.ptoPeriod(2)
		}
	}
	return Never
}

func (c *Conn) awaitingPeerValidation() bool {
	return !c.server && !c.peerValidated && !c.confirmed
}

func (c *Conn) probeHandshakeOnDuplicate() {
	if c.server || !c.ready || c.confirmed || !c.spaces[0].discarded || c.earlyHandshakeProbe || c.probes[1] != 0 {
		return
	}
	s := &c.spaces[1]
	if s.hasPendingCrypto() || s.cryptoUnacked.next(0, s.cryptoWrite, true) == s.cryptoWrite {
		return
	}
	// A new packet retransmitting the server's flight suggests our
	// Finished was lost. Send one early probe per connection (§6.2.3).
	c.earlyHandshakeProbe = true
	c.probes[1] = 1
	c.resetProbeCursor(1)
	c.resetProbeCursor(2)
}

func (c *Conn) resetProbeCursor(i int) {
	s := &c.spaces[i]
	s.probeCursor, s.cryptoProbeFrom = 0, 0
	if i == 2 && !c.confirmed {
		// A single early Handshake probe may unblock the peer. Use its
		// 1-RTT space for a request before retransmitting control frames.
		for _, p := range s.sent[:s.active] {
			if p.body.kind == 8 && c.pendingSegment(p.body).kind != 0 {
				s.probeCursor = p.pn
				break
			}
		}
	}
}

func (c *Conn) deadline() (Time, int, bool) {
	if c.close.state == Closing || c.close.state == Draining {
		return c.close.until, -1, false
	}
	if c.close.state == Closed || c.err != nil || !c.started {
		return Never, 0, false
	}
	loss, pto := Never, Never
	lossSpace, ptoSpace := 0, 0
	// RFC 9002 §6.2.2.1 and Appendices A.6 and A.8. An unvalidated
	// server needs credit for a probe datagram. Recompute on each call so
	// new receive credit can restore the PTO, even if it is already due.
	ptoBlocked := c.amplificationBlocked(c.MaxUDPPayloadSize())
	for i := range c.spaces {
		s := &c.spaces[i]
		if s.discarded {
			continue
		}
		// Outstanding packets are compacted in send order. Only the
		// oldest can supply the earliest time-threshold loss deadline.
		if s.active != 0 && s.sent[0].pn+1 < s.largestAck {
			if t := s.sent[0].time + c.lossDelay(s); t < loss {
				loss = t
				lossSpace = i
			}
		}
		// RFC 9002 §6.2.1 arms the timer for Application Data once
		// confirmed. Before then it can ride along with Handshake probes.
		if ptoBlocked || !c.hasRecoveryPackets(i) || (i == 2 && !c.confirmed) {
			continue
		}
		if t := s.lastEliciting + (c.ptoPeriod(i) << min(c.ptoCount, 16)); t < pto {
			pto = t
			ptoSpace = i
		}
	}
	if c.awaitingPeerValidation() {
		// RFC 9002 §6.2.2.1 requires a client probe even after all Initials
		// are acknowledged. Use Handshake as soon as it can validate the path.
		if c.spaces[1].tx.aead != nil {
			ptoSpace = 1
		}
		if pto == Never {
			// Appendix A.8 starts this interval at the event that armed it.
			// Timer reads and early wakeups leave that origin intact.
			pto = c.antiDeadlockStart + (c.ptoPeriod(ptoSpace) << min(c.ptoCount, 16))
		}
	}
	if loss != Never {
		if loss < c.idleAt {
			return loss, lossSpace, true
		}
		return c.idleAt, -1, false
	}
	if c.idleAt <= pto {
		return c.idleAt, -1, false
	}
	return pto, ptoSpace, false
}
func (c *Conn) NextTimeout() Time {
	deadline, _, _ := c.deadline()
	if c.close.state == Active {
		liveness := c.livenessTimeout()
		if c.pacingBlocked {
			liveness = max(liveness, c.pacing.next)
			deadline = min(deadline, c.pacing.next)
		}
		deadline = min(deadline, liveness)
		// Only application ACKs can be delayed.
		s := &c.spaces[2]
		// An ACK blocked by amplification must wait for receive credit or
		// path validation. An expired ACK deadline would prevent UDP reads.
		if !s.discarded && s.tx.aead != nil && s.ackCount != 0 && !s.ack &&
			!c.amplificationBlocked(c.MaxUDPPayloadSize()) {
			deadline = min(deadline, s.ackAt)
		}
	}
	return min(deadline, c.pmtuTimeout(), c.pathTimeout())
}
func (c *Conn) HandleTimeout(now Time) {
	c.setTime(now)
	c.handlePathTimeout()
	c.handlePMTUTimeout()
	t, i, loss := c.deadline()
	if now < t || t == Never {
		return
	}
	if i < 0 {
		if c.close.state == Active {
			c.err = ErrIdle
		}
		c.Close()
		return
	}
	if loss {
		c.detectLoss(i)
		c.antiDeadlockStart = now
		return
	}
	if i == 2 && c.hasLargePMTUPacket() {
		c.mtu.largePTOs++
		if c.mtu.largePTOs >= 3 {
			c.resetPMTU()
		}
	}
	c.ptoCount++
	var probes [3]uint8
	probes[i] = 2
	if c.awaitingPeerValidation() && c.spaces[0].active == 0 && c.spaces[1].active == 0 {
		// One ack-eliciting packet is enough to unblock the server (Appendix A.9).
		probes[i] = 1
		c.antiDeadlockStart = now
	}
	if c.server && i < 2 {
		initial := &c.spaces[0]
		if !initial.discarded && initial.cryptoUnacked.next(0, initial.cryptoWrite, true) < initial.cryptoWrite {
			probes[0] = 2
		}
		handshake := &c.spaces[1]
		if !handshake.discarded && (handshake.active != 0 || handshake.retries != 0 || handshake.hasPendingCrypto()) {
			probes[1] = 2
		}
	}
	for i, count := range probes {
		if count != 0 {
			c.resetProbeCursor(i)
		}
	}
	if i == 1 && !c.server {
		c.resetProbeCursor(2)
	}
	c.probes = probes
}

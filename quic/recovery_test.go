package quic

import "testing"

const recoveryMS Time = 1e6

func recoveryConn() *Conn {
	return &Conn{
		cwnd: 12000, ssthresh: 1 << 30, recoveryStart: -1, cubicEpoch: -1,
		srtt: 30 * recoveryMS, minRTT: 30 * recoveryMS,
		idleAt: Never, started: true, confirmed: true,
	}
}

func recordRecoveryPacket(c *Conn, space int, pn uint64, sent Time) {
	s := &c.spaces[space]
	s.next = pn + 1
	s.sent[s.active] = sentPacket{pn: pn, size: 1200, time: sent, body: segment{kind: 6, length: 1}}
	s.active++
	c.inFlight += 1200
	*s.previous(pn) = packetHistory{time: sent, rttKnown: true, eliciting: true}
}

func ackRecovery(t *testing.T, c *Conn, space int, pns ...uint64) {
	t.Helper()
	var received ranges
	for _, pn := range pns {
		received.add(pn, pn+1)
	}
	b := appendAck(nil, &received, 0, [4]uint64{})
	if err := c.acknowledge(space, &reader{b: b[1:]}, false); err != nil {
		t.Fatal(err)
	}
}

func TestAdaptivePacketThreshold(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 4, 3
	c.now = 30 * recoveryMS
	c.detectLoss(2)
	if s.active != 1 {
		t.Fatal("two newer packets declared a loss with the default threshold")
	}
	s.largestAck = 4
	c.detectLoss(2)
	if s.active != 0 || s.retries != 1 || c.inFlight != 0 {
		t.Fatal("third newer packet did not trigger loss and queue retransmission")
	}

	c.now++
	ackRecovery(t, c, 2, 0)
	ackRecovery(t, c, 2, 0)
	if threshold := packetThreshold + s.reordering.packets; threshold != 4 ||
		c.RecoveryStats().SpuriousLosses != 1 || s.retries != 1 || c.inFlight != 0 {
		t.Fatalf("late ACK produced threshold %d, stats %+v, %d retries and %d bytes in flight",
			threshold, c.RecoveryStats(), s.retries, c.inFlight)
	}
	if delay := c.lossDelay(s); delay != 33750000 {
		t.Fatalf("packet-only reordering changed loss delay to %d", delay)
	}

	recordRecoveryPacket(c, 2, 4, c.now)
	s.next, s.largestAck = 8, 8
	c.detectLoss(2)
	if s.active != 1 {
		t.Fatal("adapted threshold failed to tolerate three newer packets")
	}
	s.next, s.largestAck = 40, 40
	c.detectLoss(2)
	ackRecovery(t, c, 2, 4)
	if threshold := packetThreshold + s.reordering.packets; threshold != maxPacketThreshold {
		t.Fatalf("packet threshold %d, want cap %d", threshold, maxPacketThreshold)
	}
	if c.spaces[1].reordering != (reorderingThresholds{}) {
		t.Fatal("reordering in application data affected a different packet number space")
	}
}

func TestAdaptiveTimeThreshold(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 2, 2
	delay := c.lossDelay(s)
	if delay != 33750000 {
		t.Fatalf("default loss delay %d, want 9/8 RTT", delay)
	}
	c.now = delay
	c.detectLoss(2)
	if s.active != 0 || !s.previous(0).timeThresholdLoss {
		t.Fatal("time threshold failed to declare loss")
	}

	c.now = 37 * recoveryMS
	ackRecovery(t, c, 2, 0)
	delay = c.lossDelay(s)
	if delay != 37500000 {
		t.Fatalf("adjusted loss delay %d, want 10/8 RTT", delay)
	}

	recordRecoveryPacket(c, 2, 2, c.now)
	s.next, s.largestAck = 4, 4
	deadline, space, loss := c.deadline()
	if deadline != c.now+delay || space != 2 || !loss {
		t.Fatalf("adapted loss deadline %d, space %d, loss %v", deadline, space, loss)
	}
	c.HandleTimeout(deadline - 1)
	if s.active != 1 {
		t.Fatal("packet expired before the adapted deadline")
	}
	c.HandleTimeout(deadline)
	if s.active != 0 {
		t.Fatal("packet survived the adapted deadline")
	}
	c.now += 60 * recoveryMS
	ackRecovery(t, c, 2, 2)
	if delay = c.lossDelay(s); delay != 2*c.srtt {
		t.Fatalf("loss delay %d, want cap %d", delay, 2*c.srtt)
	}
}

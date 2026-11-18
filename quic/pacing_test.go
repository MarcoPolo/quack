package quic

import "testing"

func TestPacingDeadline(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	c := p.client
	c.pacing = pacer{}
	c.srtt, c.cwnd = 30e6, 48*DatagramSize
	id, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(id, make([]byte, 32*DatagramSize), false); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != MaxPacingBurst {
		t.Fatalf("initial burst = %d", n)
	}
	at := c.NextTimeout()
	if at <= p.now || at != c.pacing.next {
		t.Fatalf("next pacing deadline = %d, now = %d", at, p.now)
	}
	if got := c.Send(at-1, p.packets[:]); got != 0 {
		t.Fatalf("sent %d before deadline", got)
	}
	c.HandleTimeout(at)
	if got := c.Send(at, p.packets[:]); got != 1 {
		t.Fatalf("sent %d at deadline", got)
	}
}

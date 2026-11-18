package quic

import "testing"

func TestPacingDeadline(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	c := p.client
	c.pacing = pacer{}
	c.srtt, c.cwnd = 80e6, 48*DatagramSize
	id, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(id, make([]byte, 64*DatagramSize), false); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != len(p.packets) {
		t.Fatalf("initial burst = %d", n)
	}
	at := c.NextTimeout()
	if at < p.now+pacingQuantum || at != c.pacing.next {
		t.Fatalf("next pacing deadline = %d, now = %d", at, p.now)
	}
	if got := c.Send(at-1, p.packets[:]); got != 0 {
		t.Fatalf("sent %d before deadline", got)
	}
	c.HandleTimeout(at)
	if got := c.Send(at, p.packets[:]); got == 0 {
		t.Fatal("pacer did not refill at its deadline")
	}
}

func TestPacingFastPath(t *testing.T) {
	var p pacer
	const mtu = DatagramSize
	const cwnd = 32 * mtu

	credit := p.budget(0, 60e6, cwnd, mtu)
	if credit != cwnd {
		t.Fatalf("initial credit = %d, want %d", credit, cwnd)
	}
	p.sent(0, 60e6, cwnd, mtu, credit, true)
	if got := p.budget(pacingQuantum, 60e6, cwnd, mtu); got != 0 {
		t.Fatalf("credit before deadline = %d", got)
	}
	for _, mtu := range []int{DatagramSize, MaxDatagramSize} {
		if got := p.budget(pacingQuantum, 20e6, cwnd, mtu); got >= 0 || p.next != 0 {
			t.Fatalf("fast path with MTU %d kept pacing, credit = %d, deadline = %d", mtu, got, p.next)
		}
	}
	if got := p.budget(2*pacingQuantum, 60e6, cwnd, mtu); got != cwnd {
		t.Fatalf("credit after returning to a slow path = %d, want %d", got, cwnd)
	}
}

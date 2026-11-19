package quic

import (
	"bytes"
	"fmt"
	"testing"
)

func (p *corePair) pmtuStep() {
	p.exchange()
	deadline := min(p.client.NextTimeout(), p.server.NextTimeout())
	if deadline != Never && (p.client.mtu.probe != 0 || p.server.mtu.probe != 0) {
		p.now = max(p.now, deadline)
	}
	p.client.HandleTimeout(p.now)
	p.server.HandleTimeout(p.now)
}

func TestPMTUDiscovery(t *testing.T) {
	for _, tc := range []struct {
		ipMTU, local, peer, route, want, maxProbes int
	}{
		{1400, 1452, 1452, 0, 1352, 13},
		{1407, 1452, 1452, 0, 1352, 13},
		{1500, 1452, 1452, 0, 1452, 2},
		{1500, 9000, 9000, 1451, 1451, 2},
		{9000, 1452, 9000, 0, 1452, 2},
		{9000, 9000, 9000, 0, 8952, 18},
		{9000, 9000, 2000, 0, 2000, 2},
	} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			p := newCorePair(t, false, tc.local, tc.peer)
			if err := p.client.SetPathUDPPayloadLimit(tc.route); err != nil {
				t.Fatal(err)
			}
			p.client.resetPMTU()
			p.server.resetPMTU()
			probes := 0
			p.drop = func(fromClient bool, d Datagram) bool {
				if fromClient && d.probeOwner != nil {
					probes++
					ceiling := min(tc.local, tc.peer)
					if tc.route != 0 {
						ceiling = min(ceiling, tc.route)
					}
					if len(d.Data) > ceiling {
						t.Fatal("probe exceeded a configured ceiling")
					}
				}
				return len(d.Data) > tc.ipMTU-48
			}
			for i := 0; i < 250 && (p.client.mtu.state != pmtuComplete || p.server.mtu.state != pmtuComplete); i++ {
				p.pmtuStep()
			}
			t.Logf("PLPMTU=%d probes=%d", p.client.PLPMTU(), probes)
			if p.client.mtu.state != pmtuComplete || p.client.PLPMTU() != tc.want || probes < 2 || probes > tc.maxProbes {
				t.Fatalf("state %v, PLPMTU %d, probes %d; want %d in at most %d probes", p.client.mtu.state, p.client.PLPMTU(), probes, tc.want, tc.maxProbes)
			}
		})
	}
}

func TestPMTUBlackHoleTransfer(t *testing.T) {
	p := newCorePair(t, false, 1472, 1472)
	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("path shrank"), 16000)
	if _, err := p.client.Write(id, data, true); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	p.receiveServer(n)
	p.sendServer()
	p.drop = func(_ bool, d Datagram) bool { return len(d.Data) > 1232 }
	dst := make([]byte, len(data))
	read := 0
	sawBase := false
	for i := 0; i < 1000; i++ {
		p.exchange()
		sawBase = sawBase || p.client.PLPMTU() == minInitialSize
		n, fin := p.server.Read(id, dst[read:])
		read += n
		if fin && p.client.mtu.state == pmtuComplete {
			if !sawBase || p.client.PLPMTU() != 1232 || !bytes.Equal(data, dst) || read != len(data) {
				t.Fatalf("base=%t PLPMTU=%d bytes=%d", sawBase, p.client.PLPMTU(), read)
			}
			return
		}
		if p.client.inFlight != 0 {
			p.now = max(p.now, p.client.NextTimeout())
		}
		p.client.HandleTimeout(p.now)
		p.server.HandleTimeout(p.now)
	}
	t.Fatalf("transfer stalled after %d bytes at PLPMTU %d", read, p.client.PLPMTU())
}

func TestPMTUProbeFailurePreservesCongestionWindow(t *testing.T) {
	for _, method := range []string{"timeout", "local EMSGSIZE", "recovery loss"} {
		t.Run(method, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			p.server.keyUpdatePing = true
			p.sendServer()
			p.client.resetPMTU()
			p.prepare()
			cwnd := p.client.cwnd
			s := &p.client.spaces[2]
			if n := p.client.Send(p.now, p.packets[:1]); n != 1 || p.client.inFlight != minInitialSize || s.previous(s.next-1).ackThrough == 0 {
				t.Fatal("expected an ACK-bearing probe counted in bytes in flight")
			}
			switch method {
			case "timeout":
				p.client.HandleTimeout(p.client.mtu.next)
			case "local EMSGSIZE":
				p.packets[0].ReportTooLarge()
			case "recovery loss":
				s.largestAck = s.next + 3
				p.client.detectLoss(2)
			}
			if p.client.cwnd != cwnd || p.client.inFlight != 0 || p.client.mtu.probe != 0 ||
				s.retries != 0 || p.client.recoveryStart >= 0 || p.client.mtu.largeLosses != 0 {
				t.Fatal("probe failure affected congestion recovery")
			}
		})
	}
}

func TestPMTUOutstandingProbeAllocs(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("stream data")
	var dst [11]byte
	p.drop = func(fromClient bool, d Datagram) bool { return fromClient && d.probeOwner != nil }
	n := testing.AllocsPerRun(100, func() {
		p.client.resetPMTU()
		p.sendClient()
		probe := p.client.mtu.probe
		if probe == 0 {
			t.Fatal("probe was not sent")
		}
		if _, err := p.client.Write(id, data, false); err != nil {
			t.Fatal(err)
		}
		p.exchange()
		if n, _ := p.server.Read(id, dst[:]); n != len(data) || !bytes.Equal(dst[:], data) || p.client.mtu.probe != probe {
			t.Fatal("expected stream delivery with the probe outstanding")
		}
		p.client.expirePMTUProbe()
	})
	if n != 0 {
		t.Fatalf("allocated %.2f times per cycle", n)
	}
}

func TestPMTURaiseAndError(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	c := p.client
	// Keep the connection live until the scheduled maintenance deadline.
	c.idleAt = c.mtu.next + c.idlePeriod
	c.HandleTimeout(c.mtu.next)
	if c.mtu.state != pmtuComplete || c.mtu.next != c.now+pmtuRaiseTimer {
		t.Fatal("raise timer did not renew a capped search")
	}
	c.resetPMTU()
	for range maxPMTUProbes {
		p.prepare()
		if n := c.Send(c.now, p.packets[:]); n != 1 {
			t.Fatal("missing base validation probe")
		}
		c.HandleTimeout(c.NextTimeout())
	}
	if c.mtu.state != pmtuError || c.PLPMTU() != minInitialSize || c.pmtuReady() {
		t.Fatal("three failed base probes did not trigger error backoff")
	}
	c.idleAt = c.mtu.next + c.idlePeriod
	c.HandleTimeout(c.mtu.next)
	p.now = c.now
	p.exchange()
	if c.mtu.state != pmtuSearching {
		t.Fatal("base acknowledgment did not recover from error")
	}
}

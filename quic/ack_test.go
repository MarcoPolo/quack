package quic

import "testing"

func TestApplicationACKScheduling(t *testing.T) {
	for _, tc := range []struct {
		name      string
		marks     []ECN
		dropFirst bool
		immediate bool
	}{
		{"timer", []ECN{NotECT}, false, false},
		{"second", []ECN{NotECT, NotECT}, false, true},
		{"gap", []ECN{NotECT, NotECT}, true, true},
		{"CE", []ECN{CE}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			// Match receive time for the ACK policy fixtures.
			p.client.pacing = pacer{}
			for i, mark := range tc.marks {
				p.client.keyUpdatePing = true
				p.prepare()
				if n := p.client.Send(p.now, p.packets[:1]); n != 1 {
					t.Fatal("missing PING")
				}
				p.packets[0].ECN = mark
				if !tc.dropFirst || i != 0 {
					p.receiveServer(1)
				}
			}
			p.prepare()
			n := p.server.Send(p.now, p.packets[:])
			if (n != 0) != tc.immediate {
				t.Fatalf("sent %d immediate ACKs", n)
			}
			if !tc.immediate {
				at := p.now + localMaxAckDelay
				if p.server.NextTimeout() != at || p.server.Send(at-1, p.packets[:]) != 0 ||
					p.server.Send(at, p.packets[:]) != 1 {
					t.Fatal("ACK did not honor max_ack_delay")
				}
			}
		})
	}
}

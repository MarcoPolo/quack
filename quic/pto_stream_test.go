package quic

import (
	"bytes"
	"testing"
)

func TestServerPTOProbesLostResponse(t *testing.T) {
	for _, name := range []string{"outstanding PING", "pending PING", "PMTU probe due", "oldest control"} {
		t.Run(name, func(t *testing.T) {
			p := newCorePair(t, false, minInitialSize, minInitialSize)
			c := p.server
			s := &c.spaces[2]
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.client.Write(id, []byte("request"), true); err != nil {
				t.Fatal(err)
			}
			p.now = max(p.now, p.client.pacing.next)
			p.sendClient()
			var control segment
			switch name {
			case "outstanding PING":
				c.keyUpdatePing = true
				p.now = max(p.now, c.pacing.next)
				p.prepare()
				if n := c.Send(p.now, p.packets[:1]); n != 1 || s.sent[s.active-1].body.kind != 1 {
					t.Fatal("missing older 1-RTT PING")
				}
			case "PMTU probe due":
				c.resetPMTU()
				p.prepare()
				if n := c.Send(p.now, p.packets[:1]); n != 1 || p.packets[0].probeOwner != c {
					t.Fatal("missing original PMTU probe")
				}
			case "oldest control":
				c.advertiseData = true
				p.now = max(p.now, c.pacing.next)
				p.prepare()
				if n := c.Send(p.now, p.packets[:1]); n != 1 || s.sent[s.active-1].body.kind != 0x10 {
					t.Fatal("missing older MAX_DATA")
				}
				control = s.sent[s.active-1].body
			}
			response := []byte("server response")
			if _, err := c.Write(id, response, true); err != nil {
				t.Fatal(err)
			}
			p.now = max(p.now, c.pacing.next)
			p.prepare()
			if n := c.Send(p.now, p.packets[:1]); n != 1 || s.sent[s.active-1].body.kind != 8 {
				t.Fatal("missing original 1-RTT response")
			}
			want := s.sent[s.active-1].body
			if name == "pending PING" {
				c.keyUpdatePing = true
			}
			// Lose the response and any preceding packet without an ACK.
			at, space, loss := c.deadline()
			period := c.srtt + max(4*c.rttvar, recoveryMS) + c.maxAckDelay
			if space != 2 || loss || at != p.now+period {
				t.Fatalf("recovery deadline %v in space %d, want 1-RTT PTO at %v", at, space, p.now+period)
			}
			if name == "PMTU probe due" {
				// Let the lost PMTU probe expire at the recovery deadline.
				c.mtu.next = at
			}
			probe := func() {
				c.HandleTimeout(at)
				p.prepare()
				if n := c.Send(at, p.packets[:2]); n != 2 {
					t.Fatalf("sent %d datagrams, want two PTO probes", n)
				}
				wantProbes := [2]segment{want, want}
				if control.kind != 0 {
					wantProbes[0] = control
				}
				for j, packet := range s.sent[s.active-2 : s.active] {
					if packet.body != wantProbes[j] {
						t.Fatalf("probe %d carries %+v, want %+v", j+1, packet.body, wantProbes[j])
					}
				}
				if next, _, _ := c.deadline(); next != at+2*period {
					t.Fatalf("PTO after sending probes without feedback at %v, want %v", next, at+2*period)
				}
			}
			before := *c
			if allocs := testing.AllocsPerRun(20, func() {
				*c = before
				probe()
			}); allocs != 0 {
				t.Fatalf("PTO allocated %.2f times", allocs)
			}
			streamProbe := 0
			if control.kind != 0 {
				streamProbe = 1
			}
			if err := p.client.Receive(at, p.packets[streamProbe:streamProbe+1]); err != nil {
				t.Fatal(err)
			}
			var got [64]byte
			if n, fin := p.client.Read(id, got[:]); !fin || !bytes.Equal(got[:n], response) {
				t.Fatalf("STREAM probe delivered %q, FIN=%t", got[:n], fin)
			}
		})
	}
}

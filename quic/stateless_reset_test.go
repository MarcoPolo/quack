package quic

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestStatelessResetInitialCID(t *testing.T) {
	token := [16]byte{0x12, 0x34, 0x56, 0x78}
	for _, name := range []string{"undecryptable", "unknown CID", "coalesced datagram"} {
		t.Run(name, func(t *testing.T) {
			p := newCorePairWithServerParameters(t, false, DatagramSize, DatagramSize, func(c *Conn) []byte {
				c.localResetToken = token
				return c.parameters()
			})
			c := p.client
			p.server.Close()
			id := openResetTestStream(t, c)
			writeResetTestStream(t, c, id, "peer is gone", true)
			p.now = max(p.now, c.pacing.next)
			p.prepare()
			if c.Send(p.now, p.packets[:]) == 0 {
				t.Fatal("missing outstanding request")
			}
			pto, space, loss := c.deadline()
			if space != 2 || loss || pto >= c.idleAt {
				t.Fatal("outstanding request did not arm PTO")
			}
			badToken := token
			badToken[15] ^= 1
			receive := func(d Datagram) {
				t.Helper()
				if err := c.Receive(p.now, []Datagram{d}); err != nil {
					t.Fatal(err)
				}
			}
			receive(statelessResetDatagram(40, c.LocalID(), badToken))
			receive(statelessResetDatagram(20, nil, token))
			if c.State() != Active || c.Err() != nil {
				t.Fatalf("non-reset datagrams left state %v, error %v", c.State(), c.Err())
			}
			switch name {
			case "undecryptable":
				receive(statelessResetDatagram(40, c.LocalID(), token))
			case "unknown CID":
				receive(statelessResetDatagram(21, nil, token))
			case "coalesced datagram":
				b := binary.BigEndian.AppendUint32([]byte{longFirst(2, 3, c.Version())}, c.Version())
				b = append(append(b, byte(c.localLen)), c.LocalID()...)
				b = append(b, 0, 20) // Empty SCID, 20-byte protected portion.
				b = append(b, make([]byte, 20)...)
				// The token is at the end of the datagram, beyond the first packet.
				receive(Datagram{Data: append(b, token[:]...)})
			}
			assertStatelessReset(t, p, c)
			if drain := c.NextTimeout(); drain <= pto || drain >= c.idleAt {
				t.Fatalf("draining deadline %d, prior PTO %d, idle deadline %d", drain, pto, c.idleAt)
			}
			count := c.ptoCount
			c.HandleTimeout(pto)
			if c.ptoCount != count || c.probes != [3]uint8{} || c.State() != Draining {
				t.Fatal("prior PTO fired while draining")
			}
			c.HandleTimeout(c.NextTimeout())
			if c.State() != Closed {
				t.Fatal("draining did not expire")
			}
		})
	}
}

func TestStatelessResetAfterPeerCIDRotation(t *testing.T) {
	initial, replacement := [16]byte{1}, [16]byte{2}
	p := newCorePairWithServerParameters(t, false, DatagramSize, DatagramSize, func(c *Conn) []byte {
		c.localResetToken = initial
		return c.parameters()
	})
	c := p.client
	rotation := newCIDTestFrame(1, 1, []byte("replacement CID"), replacement)
	if err := receiveStreamControl(p.now, p.server, c, rotation); err != nil {
		t.Fatal(err)
	}
	p.server.Close()
	receive := func(token [16]byte) {
		t.Helper()
		if err := c.Receive(p.now, []Datagram{statelessResetDatagram(21, nil, token)}); err != nil {
			t.Fatal(err)
		}
	}
	receive(replacement)
	if c.State() != Active {
		t.Fatal("reset matched a selected CID before it was used")
	}
	p.now = max(p.now, c.pacing.next)
	p.prepare()
	if c.Send(p.now, p.packets[:]) == 0 {
		t.Fatal("missing send with the replacement CID")
	}
	receive(initial)
	if c.State() != Active {
		t.Fatal("reset matched the retired initial CID")
	}
	c.CloseWithError(p.now, 0, "done")
	if !c.Pending() {
		t.Fatal("missing queued CONNECTION_CLOSE")
	}
	receive(replacement)
	assertStatelessReset(t, p, c)
}

func TestStatelessResetEndpointNewCID(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	c, spare := p.server, p.client.clientCIDs.entries[1]
	reset := statelessResetDatagram(40, nil, spare.token)
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: reset, Addr: p.peer}})
	if c.State() != Active {
		t.Fatal("reset matched a spare peer CID")
	}
	p.prepare()
	p.endpoint.Send(p.now, p.addressed[:])
	rotation := streamControlPacket(p.now, p.client, newCIDTestFrame(spare.sequence, spare.sequence, spare.id[:], spare.token))
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: rotation, Addr: p.peer}})
	p.now = max(p.now, c.pacing.next)
	p.prepare()
	if p.endpoint.Send(p.now, p.addressed[:]) == 0 || c.peerCIDs.current != spare.sequence {
		t.Fatal("server did not send on the rotated CID")
	}
	p.client.Close()
	wrongSource := netip.AddrPortFrom(p.peer.Addr(), p.peer.Port()+1)
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: reset, Addr: wrongSource}})
	if c.State() != Active {
		t.Fatal("reset matched a token from another address")
	}
	p.prepare()
	p.endpoint.Send(p.now, p.addressed[:])
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: reset, Addr: p.peer}})
	assertStatelessReset(t, p, c)
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: reset, Addr: p.peer}})
	p.prepare()
	if n := p.endpoint.Send(p.now, p.addressed[:]); n != 0 {
		t.Fatalf("endpoint sent %d packets after reset", n)
	}
}

func TestStatelessResetAuthenticatedSuffix(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	s := &p.server.spaces[2]
	pn := s.next
	d := streamControlPacket(p.now, p.server, []byte{1, 0, 0, 0})
	token := [16]byte(d.Data[len(d.Data)-16:])
	p.client.peerCIDs.active[0].token = token
	// The first copy authenticates, and an authentic replay must also stay active.
	for range 2 {
		if err := p.client.Receive(p.now, []Datagram{d}); err != nil {
			t.Fatal(err)
		}
		if p.client.State() != Active || p.client.Err() != nil || !p.client.spaces[2].recv.contains(pn) {
			t.Fatalf("authenticated packet left state %v, error %v", p.client.State(), p.client.Err())
		}
	}
}

func statelessResetDatagram(size int, dst []byte, token [16]byte) Datagram {
	b := make([]byte, size)
	b[0] = 0x40
	copy(b[1:], dst)
	copy(b[size-len(token):], token[:])
	return Datagram{Data: b}
}

func assertStatelessReset(t *testing.T, p *corePair, c *Conn) {
	t.Helper()
	if c.State() != Draining || !errors.Is(c.Err(), ErrStatelessReset) {
		t.Fatalf("reset left state %v, error %v, want Draining with a reset error", c.State(), c.Err())
	}
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 0 || c.Pending() {
		t.Fatalf("connection sent %d packets or has pending work after reset", n)
	}
}

func TestEndpointStatelessResetAfterRestart(t *testing.T) {
	for _, sameKey := range []bool{false, true} {
		name := "different key"
		if sameKey {
			name = "same key"
		}
		t.Run(name, func(t *testing.T) {
			p := newCorePair(t, true, DatagramSize, DatagramSize)
			cfg := p.endpoint.config
			if !sameKey {
				cfg.StatelessResetKey[0] ^= 1
			}
			mac := hmac.New(sha256.New, p.endpoint.config.StatelessResetKey[:])
			mac.Write(p.server.LocalID())
			if got := p.client.peerCIDs.initial; !got.hasToken || got.token != [16]byte(mac.Sum(nil)) {
				t.Fatal("server did not advertise the derived token")
			}
			p.endpoint.Close()
			restarted, err := NewEndpoint(cfg, 4)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(restarted.Close)
			p.endpoint = restarted
			id := openResetTestStream(t, p.client)
			writeResetTestStream(t, p.client, id, "request after server restart", true)
			p.now = max(p.now, p.client.pacing.next)
			p.sendClient()
			p.prepare()
			n := restarted.Send(p.now, p.addressed[:])
			if n != 1 || p.addressed[0].Addr != p.peer {
				t.Fatalf("restart generated %d responses", n)
			}
			if err := p.client.Receive(p.now, []Datagram{p.addressed[0].Datagram}); err != nil {
				t.Fatal(err)
			}
			if !sameKey {
				if p.client.State() != Active || p.client.Err() != nil {
					t.Fatalf("wrong-key reset left state %v, error %v", p.client.State(), p.client.Err())
				}
				return
			}
			assertStatelessReset(t, p, p.client)
			p.client.HandleTimeout(p.client.NextTimeout())
			if p.client.State() != Closed {
				t.Fatal("draining did not end")
			}
		})
	}
}

func TestEndpointStatelessResetLimits(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	input := make([]byte, 1300)
	out := []AddressedDatagram{{Datagram: Datagram{Data: make([]byte, DatagramSize)}}}
	for _, tc := range []struct {
		first byte
		size  int
		want  int
	}{
		{0x40, 0, 0}, {0x40, 20, 0}, {0x40, 21, 0},
		{0x40, 22, 21}, {0x5f, 43, 42}, {0x40, 1300, 43},
		{0x00, 40, 0}, {0xc0, 40, 0},
	} {
		input[0] = tc.first
		in := []AddressedDatagram{{Datagram: Datagram{Data: input[:tc.size]}, Addr: p.peer}}
		p.endpoint.Receive(p.now, in)
		n := p.endpoint.Send(p.now, out)
		if tc.want == 0 {
			if n != 0 {
				t.Fatalf("unexpected response to %#x/%d", tc.first, tc.size)
			}
			continue
		}
		got := out[0].Data
		if n != 1 || len(got) != tc.want || got[0]&0xc0 != 0x40 || out[0].Addr != p.peer {
			t.Fatalf("invalid reset to %#x/%d: %x", tc.first, tc.size, got)
		}
		token := statelessResetToken(p.endpoint.config.StatelessResetKey, input[1:1+endpointCIDLen])
		if !slices.Equal(got[len(got)-len(token):], token[:]) {
			t.Fatal("reset ends with the wrong token")
		}
	}

	input[0] = 0x40
	in := []AddressedDatagram{{Datagram: Datagram{Data: input}, Addr: p.peer}}
	for range 2 * endpointBatch {
		p.endpoint.Receive(p.now, in)
	}
	p.prepare()
	if n := p.endpoint.Send(p.now, p.addressed[:]); n != endpointBatch || p.endpoint.statelessCount != 0 {
		t.Fatalf("stateless queue sent %d packets and left %d queued", n, p.endpoint.statelessCount)
	}
	for _, state := range []State{Closing, Draining} {
		copy(input[1:], p.server.LocalID())
		p.server.close.state = state
		p.endpoint.Receive(p.now, in)
		if p.endpoint.statelessCount != 0 {
			t.Fatalf("queued reset for connection in state %v", state)
		}
	}
	p.server.Close()
	p.endpoint.Receive(p.now, in)
	if p.endpoint.Send(p.now, out) != 1 {
		t.Fatal("missing reset for a closed CID before slot cleanup")
	}
}

func TestEndpointStatelessResetAllocs(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	in := []AddressedDatagram{{Datagram: statelessResetDatagram(1200, nil, [16]byte{}), Addr: p.peer}}
	out := []AddressedDatagram{{Datagram: Datagram{Data: make([]byte, DatagramSize)}}}
	if allocs := testing.AllocsPerRun(100, func() {
		p.endpoint.Receive(p.now, in)
		if p.endpoint.Send(p.now, out) != 1 {
			t.Fatal("missing reset")
		}
	}); allocs != 0 {
		t.Fatalf("reset path allocated %v times per response", allocs)
	}
}

package quic

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
)

type corePair struct {
	t              *testing.T
	now            Time
	client, server *Conn
	endpoint       *Endpoint
	peer           netip.AddrPort
	wire           [32][MaxDatagramSize]byte
	packets        [32]Datagram
	addressed      [32]AddressedDatagram
	maxPayload     int
	drop           func(fromClient bool, d Datagram) bool
}

func newCorePair(t *testing.T, endpoint bool, clientMax, serverMax int) *corePair {
	t.Helper()
	return newCorePairWithServerParameters(t, endpoint, clientMax, serverMax, nil)
}

func newCorePairWithServerParameters(t *testing.T, endpoint bool, clientMax, serverMax int, serverParams func(*Conn) []byte) *corePair {
	t.Helper()
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	config := func(tlsConfig *tls.Config, seed int64, payload int) Config {
		return Config{TLS: tlsConfig, Random: rand.New(rand.NewSource(seed)), MaxUDPPayloadSize: payload}
	}
	p := &corePair{
		t: t, peer: netip.MustParseAddrPort("127.0.0.1:12345"),
		maxPayload: min(clientMax, serverMax),
	}
	p.client, err = NewClient(config(clientTLS, 1, clientMax))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.client.Close() })
	c := config(serverTLS, 2, serverMax)
	if endpoint {
		p.endpoint, err = NewEndpoint(c, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.endpoint.Close)
	}
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	if n == 0 || len(p.packets[0].Data) < minInitialSize {
		t.Fatal("missing padded client Initial")
	}
	if endpoint {
		p.receiveServer(n)
		for s := range p.endpoint.Connections() {
			p.server = s
		}
	} else {
		p.server, err = NewServer(c, p.packets[0].Data)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.server.Close() })
		if serverParams != nil {
			p.server.tls.SetTransportParameters(serverParams(p.server))
		}
		p.receiveServer(n)
	}
	if p.server == nil {
		t.Fatal("server did not accept Initial")
	}
	p.sendServer()
	for i := 0; i < 100 && (!p.client.Confirmed() || !p.server.Confirmed() || p.client.Pending() || p.server.Pending()); i++ {
		p.exchange()
	}
	if !p.client.Confirmed() || !p.server.Confirmed() || p.client.Pending() || p.server.Pending() {
		t.Fatal("handshake did not settle")
	}
	return p
}

func (p *corePair) prepare() {
	for i := range p.packets {
		p.packets[i].Data = p.wire[i][:0]
		p.addressed[i].Data = p.wire[i][:0]
	}
}

func (p *corePair) filter(fromClient bool, n int) int {
	if p.drop == nil {
		return n
	}
	count := 0
	for _, d := range p.packets[:n] {
		if !p.drop(fromClient, d) {
			p.packets[count] = d
			count++
		}
	}
	return count
}

func (p *corePair) receiveServer(n int) {
	n = p.filter(true, n)
	if p.endpoint != nil {
		for i := range n {
			p.addressed[i] = AddressedDatagram{Datagram: p.packets[i], Addr: p.peer}
		}
		p.endpoint.Receive(p.now, p.addressed[:n])
	} else if err := p.server.Receive(p.now, p.packets[:n]); err != nil {
		p.t.Fatal(err)
	}
}

func (p *corePair) sendClient() {
	p.prepare()
	p.receiveServer(p.client.Send(p.now, p.packets[:]))
}

func (p *corePair) sendServer() {
	p.prepare()
	n := 0
	if p.endpoint != nil {
		sent := p.endpoint.Send(p.now, p.addressed[:])
		for _, d := range p.addressed[:sent] {
			if d.Addr != p.peer {
				if d.pathAddr.IsValid() {
					// This client listens only on its current binding.
					continue
				}
				p.t.Fatal("endpoint sent to the wrong peer")
			}
			p.packets[n] = d.Datagram
			n++
		}
	} else {
		n = p.server.Send(p.now, p.packets[:])
	}
	n = p.filter(false, n)
	if err := p.client.Receive(p.now, p.packets[:n]); err != nil {
		p.t.Fatal(err)
	}
}

func (p *corePair) exchange() {
	p.now = max(p.now+100000, p.client.pacing.next)
	p.sendClient()
	p.now += 100000
	if p.server != nil {
		p.now = max(p.now, p.server.pacing.next)
	}
	p.sendServer()
	// Deliver timer-driven ACKs before the next scripted exchange.
	if s := &p.client.spaces[2]; s.ackCount != 0 {
		p.now = max(p.now, s.ackAt)
		p.sendClient()
	}
	if p.server != nil && p.server.spaces[2].ackCount != 0 {
		p.now = max(p.now, p.server.spaces[2].ackAt)
		p.sendServer()
	}
}

func TestEstablishedAllocs(t *testing.T) {
	for _, routed := range []bool{false, true} {
		name := "direct"
		if routed {
			name = "endpoint"
		}
		t.Run(name, func(t *testing.T) {
			p := newCorePair(t, routed, DatagramSize, DatagramSize)
			if p.client.mtu.state != pmtuComplete || p.server.mtu.state != pmtuComplete {
				t.Fatal("allocation check requires completed PMTU search")
			}
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte{7}, 768)
			var dst [768]byte
			allocs := testing.AllocsPerRun(200, func() {
				if _, err := p.client.Write(id, payload, false); err != nil {
					t.Fatal(err)
				}
				p.now += 100000
				p.sendClient()
				if n, _ := p.server.Read(id, dst[:]); n != len(dst) || !bytes.Equal(dst[:], payload) {
					t.Fatal("request data mismatch")
				}
				if _, err := p.server.Write(id, payload, false); err != nil {
					t.Fatal(err)
				}
				p.now += 100000
				p.sendServer()
				if n, _ := p.client.Read(id, dst[:]); n != len(dst) || !bytes.Equal(dst[:], payload) {
					t.Fatal("response data mismatch")
				}
			})
			if p.client.spaces[2].oldestPN == 0 || p.server.spaces[2].oldestPN == 0 {
				t.Fatal("ACKs of piggybacked ACKs did not retire receive history")
			}
			t.Logf("%.0f allocations per established bidirectional send/receive cycle", allocs)
			if allocs != 0 {
				t.Fatalf("steady state allocated %.2f times", allocs)
			}
		})
	}
}

func TestStreamRecycling(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	for cursor := uint64(0); cursor < 2000; cursor += MaxConcurrentStreams {
		for i := range MaxConcurrentStreams {
			want := (cursor + uint64(i)) * 4
			id, err := p.client.OpenStream()
			if err != nil || id != want {
				t.Fatalf("OpenStream = (%d, %v), want (%d, nil)", id, err, want)
			}
			if _, err := p.client.Write(id, []byte{7}, true); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := p.client.OpenStream(); !errors.Is(err, ErrStream) {
			t.Fatalf("wanted stream limit, got %v", err)
		}
		for i := 0; i < 100; i++ {
			p.exchange()
			var dst [1]byte
			for id := range p.server.Streams() {
				if !p.server.streamFor(id).finish {
					if n, fin := p.server.Read(id, dst[:]); n != 1 || !fin || dst[0] != 7 {
						t.Fatal("bad request")
					}
					if _, err := p.server.Write(id, []byte{8}, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			for id := range p.client.Streams() {
				if n, _ := p.client.Read(id, dst[:]); n != 0 && dst[0] != 8 {
					t.Fatal("bad response")
				}
			}
			if p.client.peerBidi >= cursor+2*MaxConcurrentStreams {
				break
			}
		}
		if p.client.peerBidi != cursor+2*MaxConcurrentStreams {
			t.Fatalf("stream credit did not advance after %d", cursor)
		}
	}
}

func TestEndpointVersionNegotiation(t *testing.T) {
	_, cfg, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEndpoint(Config{TLS: cfg, Random: rand.New(rand.NewSource(3))}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	peer := netip.MustParseAddrPort("127.0.0.1:12345")
	in := make([]byte, minInitialSize)
	copy(in, []byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 3, 9, 10, 11})
	e.Receive(0, []AddressedDatagram{{Datagram{Data: in}, peer}})
	out := []AddressedDatagram{{Datagram: Datagram{Data: make([]byte, 0, DatagramSize)}}}
	want := []byte{0, 0, 0, 0, 3, 9, 10, 11, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1}
	if e.Send(0, out) != 1 || out[0].Addr != peer || out[0].Data[0]&0x80 == 0 || !bytes.Equal(out[0].Data[1:], want) {
		t.Fatalf("wrong version negotiation: %x", out[0].Data)
	}
	for range e.Connections() {
		t.Fatal("version negotiation created a connection")
	}
}

func TestCloseAndIdle(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	p.client.CloseWithError(p.now, 7, "finished")
	p.exchange()
	var peer *PeerClose
	if p.client.State() != Closing || p.server.State() != Draining ||
		!errors.As(p.server.Err(), &peer) || peer.Code != 7 || !peer.Application || peer.Reason != "finished" {
		t.Fatalf("unexpected close states (%v, %v), peer error %v", p.client.State(), p.server.State(), p.server.Err())
	}
	p.client.HandleTimeout(p.client.NextTimeout())
	p.endpoint.HandleTimeout(p.endpoint.NextTimeout())
	if p.client.State() != Closed || p.server.State() != Closed {
		t.Fatal("closing or draining did not expire")
	}
	for range p.endpoint.Connections() {
		t.Fatal("drained connection retained by endpoint")
	}
	q := newCorePair(t, false, DatagramSize, DatagramSize)
	q.client.HandleTimeout(q.client.idleAt)
	if q.client.State() != Closed || !errors.Is(q.client.Err(), ErrIdle) {
		t.Fatal("idle did not close silently")
	}
}

func TestPayloadLimits(t *testing.T) {
	for _, caps := range [][2]int{{DatagramSize, 1200}, {4096, 2000}, {4096, 4096}} {
		t.Run(fmt.Sprint(caps), func(t *testing.T) {
			p := newCorePair(t, true, caps[0], caps[1])
			limit := min(caps[0], caps[1])
			if p.client.MaxUDPPayloadSize() != limit || p.server.MaxUDPPayloadSize() != limit {
				t.Fatal("peers disagree on payload limit")
			}
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.client.Write(id, make([]byte, limit*2), false); err != nil {
				t.Fatal(err)
			}
			sawFull := false
			for p.client.streamFor(id).sent < uint64(limit*2) {
				p.prepare()
				p.now = max(p.now, p.client.pacing.next)
				n := p.client.Send(p.now, p.packets[:])
				if n == 0 {
					t.Fatal("missing paced data")
				}
				for _, d := range p.packets[:n] {
					sawFull = sawFull || len(d.Data) >= limit-32
					if len(d.Data) > limit {
						t.Fatal("packet exceeded negotiated limit")
					}
				}
				p.receiveServer(n)
			}
			if !sawFull {
				t.Fatal("packets did not use the larger payload")
			}
			if n, _ := p.server.Read(id, make([]byte, limit*2)); n != limit*2 {
				t.Fatalf("received %d bytes", n)
			}
		})
	}
}

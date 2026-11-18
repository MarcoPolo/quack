package quic

import (
	"bytes"
	"crypto/tls"
	"errors"
	"math/rand"
	"net/netip"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
)

func newFeaturePair(t *testing.T, client, server Config) *corePair {
	t.Helper()
	p := &corePair{t: t, peer: netip.MustParseAddrPort("127.0.0.1:23456")}
	var err error
	p.endpoint, err = NewEndpoint(server, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.endpoint.Close)
	p.client, err = NewClient(client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.client.Close() })
	return p
}

func featureConfigs(t *testing.T) (Config, Config) {
	t.Helper()
	client, server, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	return Config{TLS: client, Random: rand.New(rand.NewSource(11))},
		Config{TLS: server, Random: rand.New(rand.NewSource(12))}
}

func finishFeatureHandshake(p *corePair) {
	p.t.Helper()
	for range 100 {
		p.exchange()
		for p.server = range p.endpoint.Connections() {
		}
		if p.server != nil && p.client.Confirmed() && p.server.Confirmed() &&
			!p.client.Pending() && !p.server.Pending() {
			return
		}
	}
	p.t.Fatal("handshake did not settle")
}

func TestRetryAuthenticatesCIDAndAddress(t *testing.T) {
	client, server := featureConfigs(t)
	server.RequireRetry = true
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for range p.endpoint.Connections() {
		t.Fatal("allocated a connection before validating the address")
	}
	p.prepare()
	if n := p.endpoint.Send(p.now, p.addressed[:]); n == 0 {
		t.Fatalf("sent %d datagrams, want a Retry", n)
	}
	pn := p.client.spaces[0].next
	retry := p.addressed[0].Data
	tag := retry[len(retry)-1]
	retry[len(retry)-1] ^= 1
	if err := p.client.Receive(p.now, []Datagram{{Data: retry}}); err != nil || p.client.retryLen != 0 {
		t.Fatalf("invalid Retry was acted upon: %v", err)
	}
	retry[len(retry)-1] = tag
	if err := p.client.Receive(p.now, []Datagram{{Data: retry}}); err != nil || p.client.retryLen == 0 {
		t.Fatalf("valid Retry was ignored: %v", err)
	}
	if p.client.spaces[0].next != pn {
		t.Fatal("Retry reset the Initial packet number")
	}
	_, dst, src, _ := longHeader(retry)
	otherPeer := netip.MustParseAddrPort("127.0.0.1:23457")
	token := p.client.retryToken[:p.client.retryTokenLen]
	if p.endpoint.validateRetry(p.now, otherPeer, src, dst, token, Version1) != nil ||
		p.endpoint.validateRetry(p.now+retryLifetime+1, p.peer, src, dst, token, Version1) != nil {
		t.Fatal("Retry token accepted for the wrong path or after expiry")
	}
	finishFeatureHandshake(p)
	if !p.server.validated || !bytes.Equal(p.server.initialDestination(), p.client.initialDestination()) {
		t.Fatal("Retry did not validate the path and preserve its CID")
	}
}

func TestEarlyDataAcceptanceAndReplay(t *testing.T) {
	for _, reject := range []bool{false, true} {
		name := "accept"
		if reject {
			name = "reject reduced credit"
		}
		t.Run(name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.EnableSessions, client.AllowEarlyData = true, true
			server.EnableSessions, server.AllowEarlyData = true, true
			client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			server.TLS.SetSessionTicketKeys([][32]byte{{0xfe}})
			first := newFeaturePair(t, client, server)
			finishFeatureHandshake(first)
			if _, ok := client.TLS.ClientSessionCache.Get("localhost"); !ok {
				t.Fatal("TLS ticket was not stored")
			}

			if reject {
				server.InitialMaxStreamData = 1000
			}
			p := newFeaturePair(t, client, server)
			if !p.client.EarlyReady() || p.client.Ready() {
				t.Fatal("resumed client could not queue a request before 1-RTT")
			}
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			request := []byte("GET /early\r\n")
			if _, err := p.client.Write(id, request, true); err != nil {
				t.Fatal(err)
			}
			p.sendClient()
			for p.server = range p.endpoint.Connections() {
			}
			if p.server == nil || p.server.Ready() || p.server.SessionInfo().EarlyData == reject {
				t.Fatal("unexpected server early packet acceptance")
			}
			finishFeatureHandshake(p)
			var out [32]byte
			n, fin := p.server.Read(id, out[:])
			if !fin || !bytes.Equal(request, out[:n]) {
				t.Fatalf("server got %q, FIN=%t", out[:n], fin)
			}
			for _, c := range []*Conn{p.client, p.server} {
				got := c.SessionInfo()
				if !got.Resumed || got.EarlyData == reject {
					t.Fatalf("incorrect session state: %+v", got)
				}
			}
		})
	}
}

func TestInitiatedKeyUpdateRequiresNewPhaseAck(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	// Discovery already elicited 1-RTT ACKs. Start the test at a fresh epoch boundary.
	p.client.spaces[2].txPhaseStart = p.client.spaces[2].next
	if ok, err := p.client.UpdateKeys(); err != nil || ok {
		t.Fatalf("allowed update before 1-RTT ACK: %t, %v", ok, err)
	}
	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.client.Write(id, []byte("before"), false); err != nil {
		t.Fatal(err)
	}
	p.exchange()
	if ok, err := p.client.UpdateKeys(); err != nil || !ok {
		t.Fatalf("could not initiate update after ACK: %t, %v", ok, err)
	}
	if ok, err := p.client.UpdateKeys(); err != nil || ok {
		t.Fatalf("allowed a second unacknowledged update: %t, %v", ok, err)
	}
	if _, err := p.client.Write(id, []byte(" after"), true); err != nil {
		t.Fatal(err)
	}
	p.exchange()
	p.exchange()
	if !p.client.KeyUpdateConfirmed() || !p.server.spaces[2].txPhase {
		t.Fatal("peers did not confirm the new phase")
	}
	var out [32]byte
	if n, fin := p.server.Read(id, out[:]); !fin || string(out[:n]) != "before after" {
		t.Fatalf("key update interrupted the stream: %q, FIN=%t", out[:n], fin)
	}
}

func TestServerCloseRateLimitAndDrain(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	p.server.CloseWithError(p.now, 0, "")
	deadline := p.server.NextTimeout()
	resend := p.server.close.again
	p.prepare()
	if n := p.server.Send(p.now, p.packets[:]); n != 1 {
		t.Fatalf("initial close sent %d datagrams", n)
	}
	// Drop the first close, then provoke retransmission with an authenticated PING.
	p.client.probe, p.client.probeSpace = 1, 2
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	if n == 0 {
		t.Fatal("no authenticated packet to trigger retransmission")
	}
	probe := Datagram{Data: bytes.Clone(p.packets[0].Data)}
	if err := p.server.receiveFrom(resend-1, []Datagram{probe}, p.peer); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	if p.server.Send(resend-1, p.packets[:]) != 0 {
		t.Fatal("closing responded before the rate limit permitted it")
	}
	if err := p.server.receiveFrom(resend, []Datagram{probe}, p.peer); err != nil {
		t.Fatal(err)
	}
	p.now = resend
	p.sendServer()
	var peer *PeerClose
	if p.client.State() != Draining || !errors.As(p.client.Err(), &peer) || peer.Code != 0 {
		t.Fatalf("client did not drain on server NO_ERROR: %v", p.client.Err())
	}
	p.prepare()
	if p.client.Send(p.now, p.packets[:]) != 0 {
		t.Fatal("draining client sent a datagram")
	}
	p.server.HandleTimeout(deadline)
	p.client.HandleTimeout(p.client.NextTimeout())
	if p.server.State() != Closed || p.client.State() != Closed {
		t.Fatal("close deadlines retained the wire state")
	}
}

func TestClosingFindsPeerCloseAfterAck(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	p.client.CloseWithError(p.now, 0, "")
	deadline := p.client.NextTimeout()
	// ACK for packet zero, followed by an application close with code zero.
	p.client.findPeerClose(2, []byte{2, 0, 0, 0, 0, 0x1d, 0, 0})
	if p.client.State() != Draining || p.client.Pending() || p.client.NextTimeout() != deadline {
		t.Fatal("simultaneous close did not drain through the original closing deadline")
	}
}

func TestEndpointRebinding(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:23456", "127.0.0.2:23456"} {
		t.Run(addr, func(t *testing.T) {
			p := newCorePair(t, true, DatagramSize, DatagramSize)
			old := p.peer
			p.peer = netip.MustParseAddrPort(addr)
			p.now += 100000
			p.client.probe, p.client.probeSpace = 1, 2
			p.prepare()
			if n := p.client.Send(p.now, p.packets[:]); n == 0 {
				t.Fatal("missing authenticated packet")
			}
			packet := bytes.Clone(p.packets[0].Data)
			packet[len(packet)-1] ^= 1
			p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: Datagram{Data: packet}, Addr: p.peer}})
			if p.endpoint.PeerAddress(p.server) != old {
				t.Fatal("unauthenticated packet redirected the connection")
			}
			p.receiveServer(1)
			if p.endpoint.PeerAddress(p.server) != p.peer || p.server.validated {
				t.Fatal("new address did not enter path validation")
			}
			if (p.server.srtt == 0) != (old.Addr() != p.peer.Addr()) {
				t.Fatal("RTT reset did not match the IP address change")
			}
			p.sendServer()
			if !p.client.path.respond || p.server.sentBytes > 3*p.server.receivedBytes {
				t.Fatal("server did not issue a challenge within the amplification limit")
			}
			p.sendClient()
			if !p.server.validated {
				t.Fatal("matching response did not validate the new address")
			}
			p.exchange() // Validate a full-sized probe if the first was small.
			p.sendClient()
			if p.server.path.probing {
				t.Fatal("path validation did not finish")
			}
		})
	}
}

func TestPathValidationRetriesAndExpires(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	old := p.peer
	p.peer = netip.MustParseAddrPort("127.0.0.1:23456")
	p.now += 100000
	p.client.probe, p.client.probeSpace = 1, 2
	p.sendClient()

	p.drop = func(fromClient bool, _ Datagram) bool { return !fromClient }
	p.sendServer()
	path := &p.server.path
	first := path.challenges[0].token
	p.now = path.challengeAt
	p.sendServer()
	if path.sentChallenges != 2 || path.challenges[1].token == first {
		t.Fatal("validation retry did not use a fresh token")
	}

	// Exhaust the amplification budget without any response and verify the
	// timer still expires and restores the last validated path.
	p.server.receivedBytes = p.server.sentBytes / 3
	p.server.HandleTimeout(path.challengeAt)
	if until := p.server.pathTimeout(); until <= p.server.now {
		t.Fatal("amplification-blocked probe left an expired deadline")
	}
	p.server.HandleTimeout(path.expires)
	if path.probing || !p.server.validated || p.endpoint.PeerAddress(p.server) != old {
		t.Fatal("path validation timeout did not restore the previous path")
	}
}

func TestPTOProbesOutstandingCryptoFragments(t *testing.T) {
	c := &Conn{}
	s := &c.spaces[0]
	s.sent[0] = sentPacket{pn: 1, size: 1200, body: segment{kind: 6, length: 1125}}
	s.sent[1] = sentPacket{pn: 2, size: 1200, body: segment{kind: 6, offset: 1125, length: 53}}
	s.active = 2
	for _, want := range []uint64{0, 1125, 0, 1125} {
		if got := c.nextSegment(0, true, 1160); got.kind != 6 || got.offset != want {
			t.Fatalf("PTO selected %+v, want CRYPTO at offset %d", got, want)
		}
	}
}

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
	endpoint, err := NewEndpoint(server, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(endpoint.Close)
	return newFeaturePairOnEndpoint(t, client, endpoint)
}

func newFeaturePairOnEndpoint(t *testing.T, client Config, endpoint *Endpoint) *corePair {
	t.Helper()
	p := &corePair{t: t, endpoint: endpoint, peer: netip.MustParseAddrPort("127.0.0.1:23456")}
	var err error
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
			server.EarlyDataReplayCache = new(EarlyDataReplayCache)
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
			requests := []string{"GET /early\r\n", "GET /another\r\n"}
			for i, request := range requests {
				id, err := p.client.OpenStream()
				if err != nil || id != uint64(i)*4 {
					t.Fatalf("opened stream %d: %v", id, err)
				}
				if _, err := p.client.Write(id, []byte(request), true); err != nil {
					t.Fatal(err)
				}
			}
			p.sendClient()
			if s := &p.client.spaces[2]; s.active != 1 || len(s.earlyStreams) != 1 {
				t.Fatal("expected both requests in one early packet")
			}
			for p.server = range p.endpoint.Connections() {
			}
			if p.server == nil || p.server.Ready() || p.server.SessionInfo().EarlyData == reject {
				t.Fatal("unexpected server early packet acceptance")
			}
			finishFeatureHandshake(p)
			if len(p.client.spaces[2].earlyStreams) != 0 {
				t.Fatal("retired early packet still tracked")
			}
			for i, request := range requests {
				var out [32]byte
				n, fin := p.server.Read(uint64(i)*4, out[:])
				if !fin || string(out[:n]) != request {
					t.Fatalf("server got %q, FIN=%t, want %q", out[:n], fin, request)
				}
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

func TestEarlyDataTicketReplay(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	cache := tls.NewLRUClientSessionCache(1)
	client.TLS.ClientSessionCache = cache
	server.TLS.SetSessionTicketKeys([][32]byte{{0xfe}})
	first := newFeaturePair(t, client, server)
	finishFeatureHandshake(first)
	savedTicket := func() *tls.ClientSessionState {
		t.Helper()
		ticket, ok := cache.Get("localhost")
		if !ok {
			t.Fatal("TLS ticket was not stored")
		}
		return ticket
	}

	resume := func(ticket *tls.ClientSessionState, offerEarly bool) *corePair {
		t.Helper()
		first.endpoint.Close()
		identity, state, err := ticket.ResumptionState()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := state.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		state, err = tls.ParseSessionState(encoded)
		if err != nil {
			t.Fatal(err)
		}
		cloned, err := tls.NewResumptionState(identity, state)
		if err != nil {
			t.Fatal(err)
		}
		cache.Put("localhost", cloned)
		cfg := client
		cfg.AllowEarlyData = offerEarly
		return newFeaturePairOnEndpoint(t, cfg, first.endpoint)
	}
	checkSession := func(p *corePair, early bool) {
		t.Helper()
		for _, c := range []*Conn{p.client, p.server} {
			if got := c.SessionInfo(); !got.Resumed || got.EarlyData != early {
				t.Fatalf("server=%t: session %+v, want resumption with EarlyData=%t", c.server, got, early)
			}
		}
	}
	attemptEarly := func(ticket *tls.ClientSessionState, accept bool) *tls.ClientSessionState {
		t.Helper()
		p := resume(ticket, true)
		if !p.client.EarlyReady() {
			t.Fatal("client did not offer 0-RTT")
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
		if !p.client.SessionInfo().EarlyData || p.server == nil || p.server.Ready() {
			t.Fatal("client did not send 0-RTT before the handshake completed")
		}
		if got := p.server.SessionInfo().EarlyData; got != accept || (p.server.early.aead != nil) != accept {
			t.Fatalf("server authenticated 0-RTT=%t, want %t", got, accept)
		}
		finishFeatureHandshake(p)
		checkSession(p, accept)
		if p.client.earlyRejected != !accept {
			t.Fatalf("client early data rejection=%t, want %t", p.client.earlyRejected, !accept)
		}
		var out [32]byte
		if n, fin := p.server.Read(id, out[:]); !fin || !bytes.Equal(out[:n], request) {
			t.Fatalf("server read %q, FIN=%t", out[:n], fin)
		}
		return savedTicket()
	}

	ticket := savedTicket()
	oneRTT := resume(ticket, false)
	finishFeatureHandshake(oneRTT)
	checkSession(oneRTT, false)
	fresh := attemptEarly(ticket, true)
	attemptEarly(ticket, false)
	attemptEarly(fresh, true)
}

func TestEarlyDataReplayFitsOneRTTBudget(t *testing.T) {
	if got := earlyDataReplayPayload(t, 0, true, func(packet int) bool { return packet == 2 }); got > 5000 {
		t.Fatalf("client sent %d bytes of 1-RTT payload across both connections, want at most 5000", got)
	}
}

func TestShortEarlyRequestsWithDelayedPeerFeedback(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		dropEarly func(int) bool
	}{
		{"one packet lost", func(packet int) bool { return packet == 2 }},
		{"two packets lost", func(packet int) bool { return packet == 2 || packet == 4 }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			got := earlyDataReplayPayload(t, minInitialSize, true, scenario.dropEarly)
			if got > 3500 {
				t.Fatalf("client sent %d bytes of 1-RTT payload across both connections, want at most 3500", got)
			}
		})
	}
}

func TestEarlyRequestsBeforeServerHandshakeFlight(t *testing.T) {
	// The first flight has two Initials and a 25-packet bottleneck queue.
	// Deliver the entire server flight together, including its ACKs.
	if got := earlyDataReplayPayload(t, minInitialSize, false, func(packet int) bool { return packet > 25 }); got > 5000 {
		t.Fatalf("client sent %d bytes of 1-RTT payload across both connections, want at most 5000", got)
	}
}

func earlyDataReplayPayload(t *testing.T, pathLimit int, separateInitialACK bool, dropEarly func(int) bool) int {
	t.Helper()
	client, server := featureConfigs(t)
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	server.EarlyDataReplayCache = new(EarlyDataReplayCache)
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	server.TLS.SetSessionTicketKeys([][32]byte{{0xfe}})
	client.StreamSlots, server.StreamSlots = 40, 40
	client.PathUDPPayloadLimit = pathLimit
	client.MaxStreamBytes, server.MaxStreamBytes = 4096, 4096

	oneRTTBytes := 0
	earlyPackets, dropped := 0, 0
	observe := func(p *corePair, loseEarly bool) {
		p.drop = func(fromClient bool, d Datagram) bool {
			if !fromClient {
				return false
			}
			if d.Data[0]&0x80 == 0 {
				// Exclude the short header and the four-byte packet number,
				// as the runner does when counting protected payload bytes.
				oneRTTBytes += len(d.Data) - 1 - p.client.remoteLen - 4
			} else if loseEarly && packetKind(d.Data[0], Version1) == 1 {
				earlyPackets++
				if dropEarly(earlyPackets) {
					dropped++
					return true
				}
			}
			return false
		}
	}
	request := append(append([]byte("GET /"), bytes.Repeat([]byte("a"), 250)...), '\r', '\n')
	transfer := func(p *corePair, streams int) {
		t.Helper()
		for j := range streams {
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if id != uint64(j)*4 {
				t.Fatalf("stream ID %d, want %d", id, j*4)
			}
			if n, err := p.client.Write(id, request, true); n != len(request) || err != nil {
				t.Fatalf("queued %d request bytes: %v", n, err)
			}
		}
		if p.client.EarlyReady() {
			p.sendClient()
			p.now += 25e6
			if separateInitialACK {
				// Deliver the server's first Initial ACK before its Handshake
				// flight, leaving time to send more early data with the new credit.
				p.prepare()
				if p.endpoint.Send(p.now, p.addressed[:1]) != 1 {
					t.Fatal("missing server Initial")
				}
				if err := p.client.Receive(p.now, []Datagram{p.addressed[0].Datagram}); err != nil {
					t.Fatal(err)
				}
			} else {
				sent := p.client.dataSent / uint64(len(request))
				t.Logf("first flight sent %d requests in %d early packets", sent, earlyPackets)
				if sent < 32 || earlyPackets > 25 {
					t.Fatal("expected at least 32 early requests within the queue capacity")
				}
				p.sendServer()
			}
		}
		finishFeatureHandshake(p)
		for j := range streams {
			id := uint64(j) * 4
			var got [257]byte
			if n, fin := p.server.Read(id, got[:]); !fin || !bytes.Equal(got[:n], request) {
				t.Fatalf("stream %d got %d request bytes, FIN=%t", id, n, fin)
			}
			var response [32]byte
			if n, err := p.server.Write(id, response[:], true); n != len(response) || err != nil {
				t.Fatalf("queued %d response bytes: %v", n, err)
			}
		}
		finishFeatureHandshake(p)
	}

	first := newFeaturePair(t, client, server)
	observe(first, false)
	finishFeatureHandshake(first)
	transfer(first, 1)

	resumed := newFeaturePair(t, client, server)
	if !resumed.client.EarlyReady() {
		t.Fatal("resumed client has no early data keys")
	}
	observe(resumed, true)
	transfer(resumed, 39)
	if earlyPackets == 0 || !resumed.server.SessionInfo().EarlyData {
		t.Fatalf("sent %d early packets, server accepted=%t", earlyPackets, resumed.server.SessionInfo().EarlyData)
	}
	if separateInitialACK && dropped == 0 {
		t.Fatal("no early data loss exercised")
	}
	t.Logf("client sent %d bytes of 1-RTT payload across both connections", oneRTTBytes)
	return oneRTTBytes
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
	p.client.probes[2] = 1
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
			p.client.probes[2] = 1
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
			if len(p.client.path.responses) == 0 || p.server.sentBytes > 3*p.server.receivedBytes {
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
	old := migrateTestPath(p)
	token := previousPathChallenge(p, old)
	if token == nil {
		t.Fatal("no PATH_CHALLENGE sent to the previous path")
	}
	answerPreviousPathChallenge(p, old, token)
	if p.server.validated || p.endpoint.PeerAddress(p.server) != p.peer {
		t.Fatal("answer from the previous path affected validation of the new path")
	}

	p.drop = func(fromClient bool, _ Datagram) bool { return !fromClient }
	path := &p.server.path
	first := path.challenges[0].token
	p.now = path.challengeAt
	p.sendServer()
	if path.sentChallenges != 2 || path.challenges[1].token == first {
		t.Fatal("validation retry did not use a fresh token")
	}

	// Exhaust the amplification budget on the new path and verify the timer
	// still expires and restores the revalidated previous path.
	p.server.receivedBytes = p.server.sentBytes / 3
	p.server.HandleTimeout(path.challengeAt)
	if until := p.server.pathTimeout(); until <= p.server.now {
		t.Fatal("amplification-blocked probe left an expired deadline")
	}
	p.server.HandleTimeout(path.expires)
	if p.server.State() != Active || !p.server.PathValidated() || p.endpoint.PeerAddress(p.server) != old {
		t.Fatal("path validation timeout did not restore the previous path")
	}
}

func TestPTOProbesOutstandingCryptoFragments(t *testing.T) {
	c := &Conn{}
	s := &c.spaces[0]
	s.writeCrypto(make([]byte, 1178))
	for _, want := range []uint64{0, 1125} {
		if got := c.nextSegment(0, false, 1160); got.kind != 6 || got.offset != want {
			t.Fatalf("first flight selected %+v, want CRYPTO at offset %d", got, want)
		}
	}
	for range 2 {
		s.cryptoProbeFrom = 0
		for _, want := range []uint64{0, 1125} {
			if got := c.nextSegment(0, true, 1129); got.kind != 6 || got.offset != want {
				t.Fatalf("PTO selected %+v, want CRYPTO at offset %d", got, want)
			}
		}
	}
}

package quic

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"testing"
)

func TestMaxACKDelayTransportParameter(t *testing.T) {
	for _, server := range []bool{false, true} {
		c := &Conn{server: server}
		r := reader{b: c.parameters()}
		delay := uint64(25) // RFC 9000 §18.2 default, in milliseconds.
		for len(r.b) != 0 && !r.bad {
			id := r.v()
			value := reader{b: r.take(r.v())}
			if id == 11 {
				delay = value.v()
				if value.bad || len(value.b) != 0 {
					t.Fatal("malformed max_ack_delay")
				}
			}
		}
		if r.bad || delay != 25 {
			t.Errorf("server=%v advertised max_ack_delay = %d ms, want 25 ms", server, delay)
		}
	}
}

func TestDelayedACKDeadline(t *testing.T) {
	for _, name := range []string{"pacing", "congestion window", "PMTU probe"} {
		t.Run(name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			client, server := p.client, p.server
			const rtt = 2 * recoveryMS
			client.srtt, client.minRTT = rtt, rtt
			if delay := client.ptoPeriod(2) - client.ptoPeriod(1); delay != 25*recoveryMS {
				t.Errorf("client PTO added %v ns for peer ACK delay, want 25 ms", delay)
			}
			client.keyUpdatePing = true
			p.prepare()
			ping := client.spaces[2].next
			if n := client.Send(p.now, p.packets[:1]); n != 1 {
				t.Fatal("missing client PING")
			}
			p.now += rtt / 2
			p.receiveServer(1)
			p.prepare()
			at := server.NextTimeout()
			if delay := at - p.now; delay > client.maxAckDelay {
				t.Errorf("ACK timer waits %v ns, peer was promised at most %v ns", delay, client.maxAckDelay)
			}
			if at <= p.now || server.Send(at-1, p.packets[:1]) != 0 {
				t.Fatal("expected a delayed ACK")
			}
			switch name {
			case "pacing":
				server.srtt = 100 * recoveryMS
				server.pacing = pacer{started: true, next: at + recoveryMS}
			case "congestion window":
				server.inFlight = server.cwnd
			case "PMTU probe":
				server.changePMTU(minInitialSize)
				server.beginPMTUSearch()
			}
			server.HandleTimeout(at)
			if n := server.Send(at, p.packets[:1]); n != 1 || p.packets[0].probeOwner != nil {
				t.Fatal("expected a regular ACK in the first datagram at the deadline")
			}
			if err := client.Receive(at+rtt/2, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
			if client.spaces[2].previous(ping).status != packetAcked || client.srtt != rtt {
				t.Fatalf("PING was not acknowledged with RTT corrected to %v ns (got %v ns)", rtt, client.srtt)
			}
		})
	}
}

func TestACKOnlyStreamReceiverPingsOncePerRTT(t *testing.T) {
	const step, rtt = 5 * recoveryMS, 20 * recoveryMS
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	c, server := p.client, p.server
	id, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(id, []byte("GET /file\r\n"), true); err != nil {
		t.Fatal(err)
	}
	p.sendClient()
	if _, err := server.Write(id, make([]byte, 128<<10), false); err != nil {
		t.Fatal(err)
	}
	c.srtt, c.minRTT = rtt, rtt
	server.srtt, server.minRTT = rtt, rtt
	p.now += rtt

	// Client ACKs travel back to the server and can be acknowledged by
	// stream data that reaches the client one round trip later.
	var acks [rtt / step]Datagram
	var wire [len(acks)][DatagramSize]byte
	space := &c.spaces[2]
	var lastPing Time
	for window := range 8 {
		pings := 0
		for slot := range acks {
			serverNow := p.now - rtt/2
			ack := acks[slot : slot+1]
			if ack[0].Data != nil {
				if err := server.Receive(serverNow, ack); err != nil {
					t.Fatal(err)
				}
			}
			p.prepare()
			if n := server.Send(serverNow, p.packets[:2]); n != 2 {
				t.Fatalf("server sent %d stream packets, want 2", n)
			}
			if err := c.Receive(p.now, p.packets[:2]); err != nil {
				t.Fatal(err)
			}
			ack[0].Data = wire[slot][:0]
			pn, flight := space.next, c.inFlight
			if n := c.Send(p.now, ack); n != 1 || space.previous(pn).ackThrough == 0 {
				t.Fatal("missing stream ACK")
			}
			if space.previous(pn).eliciting {
				pings++
				packet := space.sent[space.active-1]
				if packet.body.kind != 1 || c.inFlight-flight != len(ack[0].Data) {
					t.Fatal("ACK did not carry an in-flight PING")
				}
				if lastPing != 0 && p.now-lastPing < rtt {
					t.Fatalf("PINGs %v ns apart, want at least one RTT", p.now-lastPing)
				}
				lastPing = p.now
			}
			p.now += step
		}
		if pings < 1 || pings > 2 {
			t.Fatalf("RTT window %d had %d ack-eliciting ACKs, want 1 or 2", window, pings)
		}
	}
}

func TestClientProbesStalledResponse(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	c, server := p.client, p.server
	id, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(id, []byte("GET /file\r\n"), true); err != nil {
		t.Fatal(err)
	}
	p.sendClient()
	p.now += localMaxAckDelay
	p.sendServer()
	if c.inFlight != 0 {
		t.Fatal("request is still in flight")
	}
	at := p.now + c.ptoPeriod(2)
	if got := c.NextTimeout(); got != at {
		t.Fatalf("stall probe deadline = %d, want %d", got, at)
	}
	p.prepare()
	if c.Send(at-1, p.packets[:]) != 0 {
		t.Fatal("sent before a PTO of silence")
	}
	p.now = at
	before := c.idleAt
	c.HandleTimeout(at)
	p.sendClient()
	s := &c.spaces[2]
	if s.active != 1 || s.sent[0].body.kind != 1 || c.inFlight == 0 || c.idleAt <= before {
		t.Fatal("missing in-flight PING or idle timer restart")
	}
	p.now += localMaxAckDelay
	p.sendServer()
	p.prepare()
	if c.inFlight != 0 || c.Send(p.now, p.packets[:]) != 0 {
		t.Fatal("ACK of the PING triggered a send")
	}
	if _, err := server.Write(id, []byte("done"), true); err != nil {
		t.Fatal(err)
	}
	p.sendServer()
	p.now += localMaxAckDelay
	p.sendClient()
	// The complete FIN suppresses liveness probes even before Read retires the stream.
	if c.inFlight != 0 || c.NextTimeout() != c.idleAt {
		t.Fatal("liveness probe remained armed after the response completed")
	}
}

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

func TestRequestRecoveryWithoutServerACKOnlyPackets(t *testing.T) {
	for _, carrier := range []string{"PMTU probe", "HANDSHAKE_DONE"} {
		t.Run(carrier, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			p.client.pacing, p.server.pacing = pacer{}, pacer{}
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			request := []byte("GET /file\r\n")
			if _, err := p.client.Write(id, request, true); err != nil {
				t.Fatal(err)
			}
			p.prepare()
			if p.client.Send(p.now, p.packets[:1]) != 1 {
				t.Fatal("missing first request packet to drop")
			}

			// Deliver later ack-eliciting traffic and drop every standalone ACK.
			// CE forces immediate ACK_ECN feedback without advancing to PTO.
			s := &p.server.spaces[2]
			for range 4 {
				p.client.keyUpdatePing = true
				p.prepare()
				if p.client.Send(p.now, p.packets[:1]) != 1 {
					t.Fatal("missing later PING")
				}
				p.packets[0].ECN = CE
				p.receiveServer(1)
				p.prepare()
				if p.server.Send(p.now, p.packets[:1]) != 1 || s.previous(s.next-1).eliciting {
					t.Fatal("expected a standalone server ACK")
				}
			}
			if p.server.Send(p.now, p.packets[:1]) != 0 || p.server.StreamOpen(id) {
				t.Fatal("server should have no ACK due or request to process")
			}

			if carrier == "PMTU probe" {
				p.server.changePMTU(minInitialSize)
				p.server.beginPMTUSearch()
			} else {
				p.server.handshakeDone = true
			}
			p.prepare()
			if p.server.Send(p.now, p.packets[:1]) != 1 || !s.previous(s.next-1).eliciting {
				t.Fatal("missing server probe or control packet")
			}
			if carrier == "PMTU probe" && (len(p.packets[0].Data) != DatagramSize || p.packets[0].probeOwner != p.server) {
				t.Fatalf("invalid PMTU probe of %d bytes", len(p.packets[0].Data))
			}
			if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
			if p.client.spaces[2].retries != 1 {
				t.Fatal("server packet did not expose the lost request")
			}

			p.sendClient()
			buf := make([]byte, len(request))
			if n, fin := p.server.Read(id, buf); n != len(request) || !fin || !bytes.Equal(buf, request) {
				t.Fatalf("server read %q, FIN %t", buf[:n], fin)
			}
			if carrier == "PMTU probe" && (p.server.PLPMTU() != DatagramSize || p.server.inFlight != 0) {
				t.Fatal("acknowledged probe did not raise PLPMTU and leave flight")
			}
			response := []byte("response")
			if _, err := p.server.Write(id, response, true); err != nil {
				t.Fatal(err)
			}
			p.sendServer()
			if n, fin := p.client.Read(id, buf); n != len(response) || !fin || !bytes.Equal(buf[:n], response) {
				t.Fatalf("client read %q, FIN %t", buf[:n], fin)
			}
		})
	}
}

func TestACKOfACKOnlyPacketTrimsRanges(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	p.client.keyUpdatePing = true
	p.sendClient()
	s := &p.server.spaces[2]
	p.now += localMaxAckDelay
	p.prepare()
	ackPN := s.next
	if p.server.Send(p.now, p.packets[:1]) != 1 || s.previous(ackPN).eliciting {
		t.Fatal("missing standalone ACK")
	}
	through := s.previous(ackPN).ackThrough
	if through == 0 || through != s.largestEliciting {
		t.Fatal("standalone ACK did not cover the latest PING")
	}

	// The peer can include the ACK-only packet when it later sends an ACK.
	ackRecovery(t, p.server, 2, ackPN)
	if s.oldestPN != through || s.recv.contains(through-1) {
		t.Fatal("acknowledged receive range was retained")
	}
	p.server.keyUpdatePing = true
	p.prepare()
	if p.server.Send(p.now, p.packets[:1]) != 1 || s.previous(s.next-1).ackThrough != 0 {
		t.Fatal("retired ACK was repeated on a later PING")
	}
}

func TestInitialProbeAcknowledgesACKOnlyPackets(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	server.TLS.CurvePreferences = client.TLS.CurvePreferences
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil || p.client.spaces[0].next != 2 {
		t.Fatal("expected a two-packet ClientHello")
	}
	in, out := &p.client.spaces[0], &p.server.spaces[0]
	p.now += 5 * recoveryMS
	p.prepare()
	p.server.Send(p.now, p.packets[:]) // Lose the first ServerHello flight.
	if out.active == 0 || out.sent[0].body.kind != 6 {
		t.Fatal("missing server Initial CRYPTO")
	}
	serverHello := out.sent[0].pn
	firstProbe := out.next
	p.now = p.server.NextTimeout()
	p.server.HandleTimeout(p.now)
	p.prepare()
	p.server.Send(p.now, p.packets[:]) // Lose the ServerHello probes too.
	if out.next <= firstProbe || out.active == 0 || out.sent[out.active-1].body.kind != 6 {
		t.Fatal("missing ServerHello retransmissions")
	}

	// Model a peer that stops probing Initial. It sends only Initial ACKs
	// in response to the client's retransmitted ClientHello.
	p.now = max(p.now, p.client.NextTimeout())
	p.client.HandleTimeout(p.now)
	var ackOnly [2]uint64
	p.prepare()
	if p.client.Send(p.now, p.packets[:len(ackOnly)]) != len(ackOnly) || in.active != 4 {
		t.Fatal("missing ClientHello probes")
	}
	reply := p.packets[len(ackOnly) : len(ackOnly)+1]
	for i := range ackOnly {
		p.addressed[0] = AddressedDatagram{Datagram: p.packets[i], Addr: p.peer}
		p.endpoint.Receive(p.now, p.addressed[:1])
		p.now += 5 * recoveryMS
		ackOnly[i] = out.next
		if p.server.Send(p.now, reply) != 1 || out.next != ackOnly[i]+1 || out.previous(ackOnly[i]).eliciting {
			t.Fatal("expected a standalone server Initial ACK")
		}
		if err := p.client.Receive(p.now, reply); err != nil {
			t.Fatal(err)
		}
	}
	p.prepare()
	if in.active != 0 || in.largestEliciting != 0 || p.client.Send(p.now, p.packets[:1]) != 0 {
		t.Fatal("expected all ClientHello packets acknowledged and no standalone client ACK")
	}

	p.now = p.client.NextTimeout()
	p.client.HandleTimeout(p.now)
	p.prepare()
	if p.client.Send(p.now, p.packets[:1]) != 1 || in.active != 1 || in.sent[0].body.kind != 1 {
		t.Fatal("expected an Initial PING probe")
	}
	p.receiveServer(1)
	for _, pn := range ackOnly {
		if out.previous(pn).status != packetAcked {
			t.Errorf("client probe did not acknowledge server Initial packet %d", pn)
		}
	}
	if out.largestAck < firstProbe+1+packetThreshold || out.previous(serverHello).status != packetLost || !out.hasPendingCrypto() {
		t.Fatal("client probe ACK did not expose the missing ServerHello")
	}
}

func TestHandshakePTORepeatsACK(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	p.sendClient()
	p.sendServer()
	s := &p.client.spaces[1]
	if !p.client.Ready() || p.client.Confirmed() || s.largestEliciting == 0 {
		t.Fatal("expected the server Handshake flight before confirmation")
	}
	p.prepare()
	pn := s.next
	p.client.Send(p.now, p.packets[:]) // Drop the client Handshake flight, including its ACK.
	if s.next != pn+1 || s.previous(pn).ackThrough != s.largestEliciting || s.ack {
		t.Fatal("missing ACK on the original Handshake flight")
	}
	p.now = p.client.NextTimeout()
	p.client.HandleTimeout(p.now)
	if p.client.probes != [3]uint8{1: 2} {
		t.Fatal("expected a Handshake PTO")
	}
	p.prepare()
	pn = s.next
	if p.client.Send(p.now, p.packets[:1]) != 1 || s.next != pn+1 || s.previous(pn).ackThrough != s.largestEliciting {
		t.Fatal("Handshake PTO did not repeat the ACK")
	}
	p.receiveServer(1)
	finishFeatureHandshake(p)
}

func TestHandshakeProbeAcknowledgesACKOnlyPacket(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	p.now += 5e6
	p.sendServer()
	p.now += 5e6
	dropHandshake := func(fromClient bool, d Datagram) bool {
		return fromClient && d.Data[0]&0x80 != 0 && packetKind(d.Data[0], Version1) == 2
	}
	p.drop = dropHandshake
	p.sendClient() // Drop the first client Finished.
	p.drop = nil
	in, out := &p.client.spaces[1], &p.server.spaces[1]
	if !p.client.Ready() || p.server.Ready() || in.active != 1 || in.sent[0].pn != 0 {
		t.Fatal("expected unacknowledged client Finished in Handshake packet 0")
	}
	p.now = p.server.NextTimeout()
	p.server.HandleTimeout(p.now)
	probe := func() {
		t.Helper()
		p.prepare()
		if n := p.server.Send(p.now, p.packets[:1]); n != 1 || packetKind(p.packets[0].Data[0], Version1) != 2 {
			t.Fatalf("missing server Handshake probe: datagrams=%d probes=%v credit=%d", n, p.server.probes, 3*p.server.receivedBytes-p.server.sentBytes)
		}
		if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
			t.Fatal(err)
		}
	}
	probe()
	p.now += 5e6
	p.drop = dropHandshake
	p.sendClient() // Also lose the one early probe triggered by duplicate CRYPTO.
	p.drop = nil
	if in.next != 2 || in.previous(1).crypto.length == 0 || p.client.ptoCount != 0 {
		t.Fatal("expected an early Finished retransmission with no PTO backoff")
	}
	p.now += 5e6
	probe()
	// Let the server arm another probe while its CRYPTO is in flight.
	p.now = p.server.NextTimeout()
	p.server.HandleTimeout(p.now)
	p.sendClient()
	if in.next != 3 || in.previous(2).eliciting || out.largestEliciting != 0 || !out.recv.contains(2) || out.ack {
		t.Fatal("expected client Handshake packet 2 to carry only an ACK")
	}
	probe()
	if out.previous(out.next-1).ackThrough != 3 || !in.hasPendingCrypto() {
		t.Fatal("server probe failed to acknowledge packet 2 and expose the lost Finished")
	}
	p.sendClient()
	p.sendServer()
	if !p.server.Confirmed() || !p.client.Confirmed() {
		t.Fatal("handshake did not finish after the client's loss detection")
	}
}

func TestPathResponseRepeatsACKOnActivePath(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	p.client.keyUpdatePing = true
	p.sendClient()
	s := &p.server.spaces[2]
	paths := []netip.AddrPort{p.peer, netip.MustParseAddrPort("127.0.0.1:12346")}
	for _, addr := range paths {
		p.server.path.source, p.server.path.received = addr, minInitialSize
		var token [8]byte
		p.server.receiveChallenge(token[:], true)
	}
	for _, addr := range paths {
		p.prepare()
		pn := s.next
		if !p.server.sendPath(&p.packets[0]) || p.packets[0].pathAddr != addr || len(p.packets[0].Data) != minInitialSize {
			t.Fatal("missing padded PATH_RESPONSE")
		}
		if got, want := s.previous(pn).ackThrough != 0, addr == p.peer; got != want {
			t.Fatalf("PATH_RESPONSE on %v carried ACK: %t, want %t", addr, got, want)
		}
	}
}

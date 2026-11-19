package quic

import (
	"bytes"
	"net/netip"
	"testing"
)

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
	p.drop = func(fromClient bool, d Datagram) bool {
		return fromClient && d.Data[0]&0x80 != 0 && packetKind(d.Data[0], Version1) == 2
	}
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
		if p.server.Send(p.now, p.packets[:1]) != 1 || packetKind(p.packets[0].Data[0], Version1) != 2 {
			t.Fatal("missing server Handshake probe")
		}
		if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
			t.Fatal(err)
		}
	}
	probe()
	p.now += 5e6
	p.sendClient()
	if out.largestEliciting != 0 || !out.recv.contains(1) || out.ack {
		t.Fatal("expected client Handshake packet 1 to carry only an ACK")
	}
	p.now += 5e6
	probe()
	if out.previous(out.next-1).ackThrough != 2 || in.retries != 1 {
		t.Fatal("server probe failed to acknowledge packet 1 and expose the lost Finished")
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
	for _, addr := range []netip.AddrPort{p.peer, netip.MustParseAddrPort("127.0.0.1:12346")} {
		p.server.path.source, p.server.path.received = addr, minInitialSize
		var token [8]byte
		p.server.receiveChallenge(token[:])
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

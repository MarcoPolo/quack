package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

const recoveryMS Time = 1e6

func recoveryConn() *Conn {
	return &Conn{
		cubicState: cubicState{cwnd: 12000, ssthresh: 1 << 30, recoveryStart: -1, cubicEpoch: -1},
		srtt:       30 * recoveryMS, minRTT: 30 * recoveryMS,
		idleAt: Never, started: true, confirmed: true,
	}
}

func recordRecoveryPacket(c *Conn, space int, pn uint64, sent Time) {
	s := &c.spaces[space]
	s.next = pn + 1
	s.sent[s.active] = sentPacket{pn: pn, size: 1200, time: sent, body: segment{kind: 0x10}}
	s.active++
	c.inFlight += 1200
	*s.previous(pn) = packetHistory{time: sent, rttKnown: true, eliciting: true}
}

func ackRecovery(t *testing.T, c *Conn, space int, pns ...uint64) {
	t.Helper()
	ackRecoveryECN(t, c, space, 0, pns...)
}

func ackRecoveryECN(t *testing.T, c *Conn, space int, ce uint64, pns ...uint64) {
	t.Helper()
	var received ranges
	for _, pn := range pns {
		received.add(pn, pn+1)
	}
	b := appendAck(nil, &received, 0, [4]uint64{CE: ce})
	if err := c.acknowledge(space, &reader{b: b[1:]}, ce != 0); err != nil {
		t.Fatal(err)
	}
}

func TestHandshakePTOAfterDelayedInitialACKs(t *testing.T) {
	c := &Conn{started: true, idleAt: Never, ptoCount: 4}
	// A server that held ACKs until receiving the whole ClientHello
	// acknowledges two older transmissions before acknowledging pn8.
	for pn, sent := range []Time{0, 0, 1000, 1000, 3000, 3000, 7000, 7000, 15000} {
		recordRecoveryPacket(c, 0, uint64(pn), sent*recoveryMS)
	}
	c.now = 15025 * recoveryMS
	ackRecovery(t, c, 0, 0)
	c.now += recoveryMS
	ackRecovery(t, c, 0, 0, 3, 5)
	c.now = 15042 * recoveryMS
	ackRecovery(t, c, 0, 0, 3, 5, 8)
	// Sending Finished discards Initial keys and rearms the timer in
	// Handshake space, without adding max_ack_delay.
	c.maxAckDelay = 25 * recoveryMS
	recordRecoveryPacket(c, 1, 0, c.now)
	c.spaces[1].lastEliciting = c.now
	c.discard(0)
	at, space, loss := c.deadline()
	if want := c.now + 3*42*recoveryMS; c.ptoCount != 0 || at != want || space != 1 || loss {
		t.Fatalf("Finished PTO after %v ms, want %v ms (space=%d loss=%t backoff=%d)",
			(at-c.now)/recoveryMS, (want-c.now)/recoveryMS, space, loss, c.ptoCount)
	}
}

func TestServerPTOSuspendsWithoutAmplificationCredit(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
	server.TLS.CurvePreferences = client.TLS.CurvePreferences
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	c := p.server
	if c == nil {
		t.Fatal("server did not accept ClientHello")
	}
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 2 {
		t.Fatalf("first server flight sent %d datagrams, want two", n)
	}
	// Lose the first flight and the server's first PTO probe. The one
	// padded ClientHello leaves enough credit for that probe only.
	p.now = c.NextTimeout()
	c.HandleTimeout(p.now)
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 1 || c.ptoCount != 1 {
		t.Fatalf("first PTO sent %d datagrams with backoff count %d", n, c.ptoCount)
	}
	if credit := 3*c.receivedBytes - c.sentBytes; c.validated || credit <= 0 || credit >= c.MaxUDPPayloadSize() {
		t.Fatalf("expected positive credit below one probe datagram, got %d bytes", credit)
	}

	period := c.ptoPeriod(0)
	for range 5 {
		if at := c.NextTimeout(); at != c.idleAt {
			t.Errorf("blocked server armed timeout at %v ns, want idle timeout at %v ns", at, c.idleAt)
		}
		p.now += period
		c.HandleTimeout(p.now)
	}
	if c.ptoCount != 1 {
		t.Errorf("blocked server increased PTO backoff count from 1 to %d", c.ptoCount)
	}

	// The client's padded PTO probe restores credit without validating the
	// address. The elapsed server PTO becomes actionable upon receipt.
	p.client.HandleTimeout(p.now)
	p.prepare()
	if n := p.client.Send(p.now, p.packets[:1]); n != 1 || len(p.packets[0].Data) < minInitialSize {
		t.Fatal("client did not send a padded Initial probe")
	}
	p.receiveServer(1)
	if c.validated {
		t.Fatal("receiving an Initial unexpectedly validated the client address")
	}
	at := c.NextTimeout()
	if at > p.now {
		t.Fatalf("elapsed server PTO did not rearm for immediate send: next timeout in %v ns (base PTO %v ns)", at-p.now, period)
	}
	c.HandleTimeout(p.now)
	if c.ptoCount != 2 {
		t.Fatalf("expected a new PTO round after credit returned, backoff count = %d", c.ptoCount)
	}
	p.prepare()
	initial := &c.spaces[0]
	pn := initial.next
	if n := c.Send(p.now, p.packets[:1]); n != 1 || initial.next == pn || !initial.previous(pn).eliciting {
		t.Fatal("server did not send an ack-eliciting Initial probe after credit returned")
	}
	if c.sentBytes > 3*c.receivedBytes {
		t.Fatal("server probe exceeded amplification credit")
	}
}

func TestServerPTOProbesInitialAndHandshake(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost bool
	}{
		{"Initial in flight", false},
		{"Initial queued behind congestion window", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			server.TLS.CurvePreferences = client.TLS.CurvePreferences
			p := newFeaturePair(t, client, server)
			p.sendClient()
			p.receiveServer(1) // A second padded datagram supplies amplification credit.
			for p.server = range p.endpoint.Connections() {
			}
			c := p.server
			initial, handshake := &c.spaces[0], &c.spaces[1]
			p.now += 5 * recoveryMS
			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n != 2 || initial.active != 1 || handshake.active != 1 {
				t.Fatalf("expected separate Initial and Handshake packets, sent %d datagrams", n)
			}
			// Drop the first flight. A Handshake packet alone cannot advance TLS.
			if tc.lost {
				// Model the later Initial ACK-only traffic and the duplicate
				// Handshake flight from earlier PTOs.
				initial.ack = true
				if n := c.Send(p.now, p.packets[:1]); n != 1 || initial.active != 1 {
					t.Fatal("missing Initial ACK-only packet")
				}
				for range 3 {
					if !handshake.queueRetry(handshake.sent[0].body) {
						t.Fatal("could not queue Handshake retransmission")
					}
					if n := c.Send(p.now, p.packets[:1]); n != 1 {
						t.Fatal("missing Handshake retransmission")
					}
				}
				c.setTime(p.now + 100*recoveryMS)
				c.cwnd = 3 * c.MaxUDPPayloadSize()
				ackRecovery(t, c, 0, 1)
				if initial.active != 0 || !initial.hasPendingCrypto() ||
					c.inFlight+c.MaxUDPPayloadSize() <= c.cwnd {
					t.Fatal("expected Initial loss detection to queue CRYPTO with no congestion credit")
				}
				p.prepare()
				if n := c.Send(c.now, p.packets[:]); n != 0 {
					t.Fatalf("sent %d datagrams before PTO", n)
				}
			}

			p.now = c.NextTimeout()
			c.HandleTimeout(p.now)
			p.prepare()
			initialPN, handshakePN := initial.next, handshake.next
			n := c.Send(p.now, p.packets[:])
			if n != 2 || packetKind(p.packets[0].Data[0], Version1) != 0 ||
				initial.next == initialPN || handshake.next == handshakePN {
				t.Fatal("PTO did not send probes in both Initial and Handshake")
			}
			if !c.validated && c.sentBytes > 3*c.receivedBytes {
				t.Fatal("probes exceeded the amplification limit")
			}
			if err := p.client.Receive(p.now, p.packets[:n]); err != nil {
				t.Fatal(err)
			}
			p.sendClient()
			p.sendServer()
			if !p.client.Confirmed() || !c.Confirmed() {
				t.Fatal("handshake did not complete after receiving the probes")
			}
		})
	}
}

func TestServerPTORepeatsCoalescedHandshakeFlight(t *testing.T) {
	for _, name := range []string{"lost first flight", "Initial ACK between probes"} {
		t.Run(name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			server.TLS.CurvePreferences = client.TLS.CurvePreferences
			p := newFeaturePair(t, client, server)
			p.sendClient()
			p.receiveServer(1) // A duplicate padded Initial supplies amplification credit.
			for p.server = range p.endpoint.Connections() {
			}
			c := p.server
			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n != 2 {
				t.Fatalf("first flight sent %d datagrams, want two", n)
			}
			if name == "Initial ACK between probes" {
				if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
					t.Fatal(err)
				}
			}

			// Drop the first probe. The second must deliver every byte the
			// client is still missing, including ServerHello if outstanding.
			p.now = c.NextTimeout()
			c.HandleTimeout(p.now)
			p.prepare()
			if n := c.Send(p.now, p.packets[:1]); n != 1 {
				t.Fatalf("first probe sent %d datagrams, want one", n)
			}
			initial := &c.spaces[0]
			wantKind := byte(0)
			if name == "Initial ACK between probes" {
				p.sendClient()
				if initial.cryptoUnacked.next(0, initial.cryptoWrite, true) != initial.cryptoWrite {
					t.Fatal("server did not retire the original ServerHello")
				}
				wantKind = 2
			}
			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n != 1 || packetKind(p.packets[0].Data[0], Version1) != wantKind {
				t.Fatalf("second probe sent %d datagrams, want one starting with packet type %d", n, wantKind)
			}
			if c.sentBytes > 3*c.receivedBytes {
				t.Fatal("probes exceeded the amplification limit")
			}
			if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
			if !p.client.Ready() {
				t.Fatal("the second probe alone did not deliver the outstanding handshake flight")
			}
			p.sendClient()
			p.sendServer()
			if !p.client.Confirmed() || !c.Confirmed() {
				t.Fatal("handshake did not complete after receiving the second probe")
			}
		})
	}
}

func TestServerPTOCoalescesAcrossAcknowledgedInitialGap(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
	server.TLS.CurvePreferences = client.TLS.CurvePreferences
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for range 2 {
		p.receiveServer(1) // Supply credit for three padded Initial fragments.
	}
	for p.server = range p.endpoint.Connections() {
	}
	c := p.server
	initial := &c.spaces[0]
	end := initial.cryptoWrite
	gapStart, gapEnd := end/3, 2*end/3
	for i, limit := range []uint64{gapStart, gapEnd, end} {
		initial.cryptoWrite = limit
		p.prepare()
		if n := c.Send(p.now, p.packets[:1]); n != 1 || initial.active != i+1 {
			t.Fatalf("could not send Initial fragment %d", i)
		}
		if i == 1 {
			if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 1 || c.spaces[1].active != 1 {
		t.Fatal("did not send the original Handshake packet")
	}
	p.now += 5 * recoveryMS
	p.sendClient()
	if initial.previous(1).status != packetAcked || initial.cryptoUnacked.next(gapStart, end, true) != gapEnd {
		t.Fatal("server did not retire the middle fragment")
	}
	// The ACK for the middle fragment also arms a loss timer for the first.
	p.now = c.NextTimeout()
	c.HandleTimeout(p.now)
	p.now = c.NextTimeout()
	c.HandleTimeout(p.now)
	p.prepare()
	firstProbe := initial.next
	var want []byte
	if initial.recv.n != 0 {
		want = appendAck(want, &initial.recv, 0, initial.receivedECN)
	}
	want = c.appendSegment(0, want, segment{kind: 6, length: uint16(gapStart)})
	want = c.appendSegment(0, want, segment{kind: 6, offset: gapEnd, length: uint16(end - gapEnd)})
	if n := c.Send(p.now, p.packets[:]); n != 2 {
		t.Fatalf("PTO sent %d datagrams, want two", n)
	}
	for i, d := range p.packets[:2] {
		off, _, _, ok := longHeader(d.Data)
		if !ok || packetKind(d.Data[0], Version1) != 0 {
			t.Fatalf("probe %d is missing an Initial packet", i+1)
		}
		r := reader{b: d.Data[off:]}
		r.take(r.v()) // Token.
		length := int(r.v())
		if r.bad || length < 20 || length > len(r.b) {
			t.Fatalf("probe %d has an invalid Initial length", i+1)
		}
		off = len(d.Data) - len(r.b)
		header := bytes.Clone(d.Data[:off+4])
		key := &p.client.spaces[0].rx
		mask := key.headerMask(d.Data[off+4 : off+20])
		header[0] ^= mask[0] & 0xf
		for j := range 4 {
			header[off+j] ^= mask[j+1]
		}
		pn := uint64(binary.BigEndian.Uint32(header[off:]))
		plain, err := key.aead.Open(nil, key.packetNonce(pn), d.Data[off+4:off+length], header)
		if pn != firstProbe+uint64(i) || err != nil || !bytes.Equal(plain, want) {
			t.Fatalf("probe %d did not carry both missing ranges without the acknowledged gap", i+1)
		}
	}
	if err := p.client.Receive(p.now, p.packets[1:2]); err != nil {
		t.Fatal(err)
	}
	if !p.client.Ready() {
		t.Fatal("second probe did not complete the outstanding flight")
	}
	finishFeatureHandshake(p)
}

func TestServerPTORetransmitsFragmentedServerHello(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	server.TLS.CurvePreferences = client.TLS.CurvePreferences
	p := newFeaturePair(t, client, server)
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	if n != 2 {
		t.Fatalf("client sent %d datagrams, want two Initials for ClientHello", n)
	}
	p.receiveServer(n)
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil {
		t.Fatal("server did not accept ClientHello")
	}
	c := p.server
	initial, handshake := &c.spaces[0], &c.spaces[1]
	p.now += 5 * recoveryMS
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 3 || initial.active != 2 || handshake.active != 1 {
		t.Fatalf("first flight had %d datagrams and %d Initial packets, want two Initials and one Handshake", n, initial.active)
	}
	// Drop the first flight and deliver only the next PTO round.
	p.now = c.NextTimeout()
	c.HandleTimeout(p.now)
	p.prepare()
	n = c.Send(p.now, p.packets[:])
	if n != 2 {
		t.Fatalf("PTO sent %d datagrams, want two", n)
	}
	for i, d := range p.packets[:n] {
		if packetKind(d.Data[0], Version1) != 0 || len(d.Data) != minInitialSize {
			t.Fatalf("PTO datagram %d starts with packet type %d and has %d bytes, want a padded Initial datagram",
				i, packetKind(d.Data[0], Version1), len(d.Data))
		}
	}
	if c.sentBytes > 3*c.receivedBytes {
		t.Fatal("probes exceeded the amplification limit")
	}
	if err := p.client.Receive(p.now, p.packets[:n]); err != nil {
		t.Fatal(err)
	}
	if p.client.spaces[1].rx.aead == nil {
		t.Fatal("first PTO did not deliver the complete ServerHello")
	}
	if !p.client.Ready() {
		t.Fatal("first PTO did not coalesce enough Handshake CRYPTO for the client to send Finished")
	}
	p.sendClient()
	p.sendServer()
	if !c.Confirmed() || !p.client.Confirmed() {
		t.Fatal("handshake did not complete after the first PTO")
	}
}

func TestServerPTOStartsWithUnacknowledgedCrypto(t *testing.T) {
	for _, name := range []string{"in flight", "declared lost"} {
		t.Run(name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			server.TLS.CurvePreferences = client.TLS.CurvePreferences
			p := newFeaturePair(t, client, server)
			p.sendClient()
			for p.server = range p.endpoint.Connections() {
			}
			if p.server == nil {
				t.Fatal("server did not accept ClientHello")
			}
			c := p.server
			initial := &c.spaces[0]
			p.now += 5 * recoveryMS
			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n < 2 || initial.active != 2 {
				t.Fatalf("first flight had %d datagrams and %d Initial packets, want a split ServerHello", n, initial.active)
			}
			first, tail := initial.sent[0], initial.sent[1].body
			if first.body.kind != 6 || first.body.offset != 0 || tail.kind != 6 || tail.offset != uint64(first.body.length) {
				t.Fatalf("unexpected ServerHello fragments %+v and %+v", first.body, tail)
			}
			if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
			if name == "declared lost" {
				// Model later ACK-only feedback arriving ahead of the ACK
				// for the first ServerHello fragment.
				for range packetThreshold {
					p.prepare()
					initial.ack = true
					if n := c.Send(p.now, p.packets[:1]); n != 1 {
						t.Fatalf("sent %d datagrams, want one ACK-only Initial", n)
					}
				}
				ackRecovery(t, c, 0, initial.next-1)
				if initial.previous(first.pn).status != packetLost {
					t.Fatal("first ServerHello fragment was not declared lost")
				}
			}
			p.now += 5 * recoveryMS
			p.sendClient()
			if initial.previous(first.pn).status != packetAcked {
				t.Fatal("server did not process the client's ACK")
			}
			if p.client.Ready() {
				t.Fatal("client completed TLS without the missing fragment")
			}

			deadline, space, loss := c.deadline()
			if deadline == Never || space < 0 || space >= 2 || loss {
				t.Fatal("missing handshake PTO")
			}
			p.now = deadline
			c.HandleTimeout(p.now)
			p.prepare()
			firstProbe := initial.next
			n := c.Send(p.now, p.packets[:])
			if n != 2 || packetKind(p.packets[0].Data[0], Version1) != 0 {
				t.Fatalf("sent %d datagrams, want two probes starting with an Initial", n)
			}
			checkedFirst := false
			for _, packet := range initial.sent[:initial.active] {
				if packet.pn < firstProbe || packet.body.kind != 6 {
					continue
				}
				if packet.pn == firstProbe {
					checkedFirst = true
					if packet.body != tail {
						t.Fatalf("first probe CRYPTO %+v, want missing tail %+v", packet.body, tail)
					}
				}
				if packet.body.offset < tail.offset {
					t.Fatalf("probe CRYPTO %+v overlaps the acknowledged prefix", packet.body)
				}
			}
			if !checkedFirst || c.sentBytes > 3*c.receivedBytes {
				t.Fatal("missing the first Initial CRYPTO probe or exceeded amplification credit")
			}
			// Keep losing the second datagram. The first must carry the
			// ServerHello tail and coalesced Handshake data.
			if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
				t.Fatal(err)
			}
			if !p.client.Ready() {
				t.Fatal("first probe did not deliver enough CRYPTO for client Finished")
			}
			p.sendClient()
			p.sendServer()
			if !p.client.Confirmed() || !c.Confirmed() {
				t.Fatal("handshake did not complete after delivering only the first probe")
			}
		})
	}
}

func TestClientPTOSkipsAcknowledgedCrypto(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	p := newFeaturePair(t, client, server)
	c := p.client
	initial := &c.spaces[0]
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 2 || initial.active != 2 {
		t.Fatalf("sent %d datagrams, want two Initials for ClientHello", n)
	}
	first, tail := initial.sent[0], initial.sent[1]
	probe := func() []sentPacket {
		t.Helper()
		deadline, i, loss := c.deadline()
		if deadline == Never || i != 0 || loss {
			t.Fatal("missing Initial PTO")
		}
		c.HandleTimeout(deadline)
		p.prepare()
		if n := c.Send(deadline, p.packets[:]); n != 2 {
			t.Fatalf("sent %d datagrams, want two Initial probes", n)
		}
		return initial.sent[initial.active-2 : initial.active]
	}
	probe() // Leave an unacknowledged copy of the original prefix in flight.
	ackRecovery(t, c, 0, first.pn)
	probes := probe()
	if probes[0].body != tail.body {
		t.Fatalf("first probe CRYPTO %+v, want missing tail %+v", probes[0].body, tail.body)
	}
	for _, got := range probes {
		if got.body.kind == 6 && got.body.offset < tail.body.offset {
			t.Fatalf("probe CRYPTO %+v overlaps the acknowledged prefix", got.body)
		}
	}
	ackRecovery(t, c, 0, probes[0].pn)
	for _, got := range probe() {
		if got.body.kind != 1 {
			t.Fatalf("probe selected %+v after all CRYPTO was acknowledged, want PING", got.body)
		}
	}
}

func TestClientAntiDeadlockPTO(t *testing.T) {
	for _, tc := range []struct {
		name  string
		curve tls.CurveID
		space int
		kind  byte
	}{
		{"Initial", tls.X25519MLKEM768, 0, 0},
		{"Handshake", tls.X25519, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.TLS.CurvePreferences = []tls.CurveID{tc.curve}
			server.TLS.CurvePreferences = client.TLS.CurvePreferences
			p := newFeaturePair(t, client, server)
			c, initial := p.client, &p.client.spaces[0]
			p.sendClient()
			for p.server = range p.endpoint.Connections() {
			}
			if p.server == nil || initial.next != uint64(2-tc.space) {
				t.Fatal("missing ClientHello packets")
			}
			clientHelloEnd := initial.next
			p.now += 5 * recoveryMS
			p.prepare()
			if n := p.server.Send(p.now, p.packets[:]); n < 2 {
				t.Fatalf("server first flight sent only %d datagrams", n)
			}
			p.now += 5 * recoveryMS
			if tc.space == 1 {
				// Deliver ServerHello and drop the rest of the TLS flight.
				if err := c.Receive(p.now, p.packets[:1]); err != nil {
					t.Fatal(err)
				}
				p.sendClient() // Acknowledge ServerHello while waiting for Handshake CRYPTO.
			}
			// Allow standalone ACKs through while the server's TLS flight is lost.
			// Temporarily consume the congestion credit to separate ACKs from CRYPTO.
			serverACK := func(deliver bool) {
				t.Helper()
				p.prepare()
				s := &p.server.spaces[tc.space]
				pn := s.next
				cwnd := p.server.cwnd
				p.server.cwnd = p.server.inFlight
				n := p.server.Send(p.now, p.packets[:1])
				p.server.cwnd = cwnd
				if n != 1 || s.next != pn+1 || s.previous(pn).eliciting {
					t.Fatal("missing standalone server ACK")
				}
				if deliver {
					p.now += 5 * recoveryMS
					if err := c.Receive(p.now, p.packets[:1]); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.space == 0 {
				p.server.spaces[0].ack = true // The first flight's ACK was lost too.
				serverACK(true)
			}
			if c.inFlight != 0 || initial.ackedThrough != clientHelloEnd || c.peerValidated || c.Ready() ||
				(c.spaces[1].tx.aead != nil) != (tc.space == 1) {
				t.Fatal("expected all Initial packets ACKed and the handshake stalled without address validation")
			}

			idle := c.idleAt
			s := &c.spaces[tc.space]
			for round := range 3 {
				backoff := round
				if tc.space == 1 && round != 0 {
					backoff-- // Sending the first Handshake packet discards Initial keys.
				}
				want := p.now + c.ptoPeriod(tc.space)<<backoff
				at := c.NextTimeout()
				if at != want || at >= idle || c.ptoCount != uint(backoff) {
					t.Fatalf("probe round %d: PTO at %v, want %v before idle at %v (backoff %d)", round+1, at, want, idle, c.ptoCount)
				}
				c.HandleTimeout(at - 1) // Waking early must preserve the pending PTO.
				if c.NextTimeout() != at || c.probes != [3]uint8{} {
					t.Fatal("early wake changed the PTO")
				}
				p.now = at
				c.HandleTimeout(p.now)
				p.prepare()
				pn := s.next
				n := c.Send(p.now, p.packets[:])
				wantPackets := 1
				if tc.space == 1 && round != 0 {
					wantPackets = 2 // Ordinary PTO while the unacknowledged PINGs are in flight.
				}
				if n != wantPackets || s.next != pn+uint64(n) || c.State() != Active {
					t.Fatalf("probe round %d: sent %d datagrams, want %d in %s", round+1, n, wantPackets, tc.name)
				}
				for j, d := range p.packets[:n] {
					if packetKind(d.Data[0], Version1) != tc.kind || !s.previous(pn+uint64(j)).eliciting ||
						s.previous(pn+uint64(j)).crypto.length != 0 || tc.space == 0 && len(d.Data) < minInitialSize {
						t.Fatalf("probe round %d: want %s PING with no acknowledged CRYPTO", round+1, tc.name)
					}
				}
				p.receiveServer(n)
				if tc.space == 0 {
					serverACK(true)
					if c.inFlight != 0 || c.peerValidated {
						t.Fatal("Initial ACK should empty the flight without proving validation")
					}
				} else if round == 2 {
					serverACK(true)
					if c.inFlight != 0 || !c.peerValidated || c.Confirmed() || c.NextTimeout() != c.idleAt {
						t.Fatal("Handshake ACK should disarm the PTO with no packets in flight")
					}
				} else {
					serverACK(false) // Drop the Handshake ACK and keep probing.
				}
			}
			p.now = max(p.now, p.server.NextTimeout())
			p.server.HandleTimeout(p.now)
			if p.now >= idle {
				t.Fatal("server recovery exceeded the original idle window")
			}
			finishFeatureHandshake(p)
		})
	}
}

func TestAdaptivePacketThreshold(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 4, 3
	c.now = 30 * recoveryMS
	c.detectLoss(2)
	if s.active != 1 {
		t.Fatal("two newer packets declared a loss with the default threshold")
	}
	s.largestAck = 4
	c.detectLoss(2)
	if s.active != 0 || s.retries != 1 || c.inFlight != 0 {
		t.Fatal("third newer packet did not trigger loss and queue retransmission")
	}

	c.now++
	ackRecovery(t, c, 2, 0)
	ackRecovery(t, c, 2, 0)
	if threshold := packetThreshold + s.reordering.packets; threshold != 4 ||
		c.RecoveryStats().SpuriousLosses != 1 || s.retries != 1 || c.inFlight != 0 {
		t.Fatalf("late ACK produced threshold %d, stats %+v, %d retries and %d bytes in flight",
			threshold, c.RecoveryStats(), s.retries, c.inFlight)
	}
	if delay := c.lossDelay(s); delay != 33750000 {
		t.Fatalf("packet-only reordering changed loss delay to %d", delay)
	}

	recordRecoveryPacket(c, 2, 4, c.now)
	s.next, s.largestAck = 8, 8
	c.detectLoss(2)
	if s.active != 1 {
		t.Fatal("adapted threshold failed to tolerate three newer packets")
	}
	s.next, s.largestAck = 40, 40
	c.detectLoss(2)
	ackRecovery(t, c, 2, 4)
	if threshold := packetThreshold + s.reordering.packets; threshold != maxPacketThreshold {
		t.Fatalf("packet threshold %d, want cap %d", threshold, maxPacketThreshold)
	}
	if c.spaces[1].reordering != (reorderingThresholds{}) {
		t.Fatal("reordering in application data affected a different packet number space")
	}
}

func TestAdaptiveTimeThreshold(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 2, 2
	delay := c.lossDelay(s)
	if delay != 33750000 {
		t.Fatalf("default loss delay %d, want 9/8 RTT", delay)
	}
	c.now = delay
	c.detectLoss(2)
	if s.active != 0 || !s.previous(0).timeThresholdLoss {
		t.Fatal("time threshold failed to declare loss")
	}

	c.now = 37 * recoveryMS
	ackRecovery(t, c, 2, 0)
	delay = c.lossDelay(s)
	if delay != 37500000 {
		t.Fatalf("adjusted loss delay %d, want 10/8 RTT", delay)
	}

	recordRecoveryPacket(c, 2, 2, c.now)
	s.next, s.largestAck = 4, 4
	deadline, space, loss := c.deadline()
	if deadline != c.now+delay || space != 2 || !loss {
		t.Fatalf("adapted loss deadline %d, space %d, loss %v", deadline, space, loss)
	}
	c.HandleTimeout(deadline - 1)
	if s.active != 1 {
		t.Fatal("packet expired before the adapted deadline")
	}
	c.HandleTimeout(deadline)
	if s.active != 0 {
		t.Fatal("packet survived the adapted deadline")
	}
	c.now += 60 * recoveryMS
	ackRecovery(t, c, 2, 2)
	if delay = c.lossDelay(s); delay != 2*c.srtt {
		t.Fatalf("loss delay %d, want cap %d", delay, 2*c.srtt)
	}
}

func TestUndoRequiresAllLossesInRecovery(t *testing.T) {
	c := recoveryConn()
	c.cubicState = cubicState{
		cwnd: 18000, ssthresh: 14000, recoveryStart: -1, cubicEpoch: 0,
		cubicMax: 16, cubicOrigin: 16, cubicK: 1, cubicPrior: 14, cubicCredit: .5, renoWindow: 15,
	}
	prior := c.cubicState

	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	recordRecoveryPacket(c, 2, 1, 0)
	s.next, s.largestAck = 5, 5
	c.now = 30 * recoveryMS
	c.detectLoss(2)

	h := &c.spaces[1]
	recordRecoveryPacket(c, 1, 0, 0)
	h.next, h.largestAck = 4, 4
	c.detectLoss(1)
	if c.cwnd >= prior.cwnd || c.RecoveryStats().CongestionEvents != 1 {
		t.Fatalf("wanted a single window reduction, got cwnd %d and %+v", c.cwnd, c.RecoveryStats())
	}

	ackRecovery(t, c, 2, 0)
	ackRecovery(t, c, 2, 0)
	ackRecovery(t, c, 2, 1)
	if c.cwnd >= prior.cwnd || c.RecoveryStats().CongestionUndos != 0 {
		t.Fatal("restored CUBIC while a loss in the handshake space was still outstanding")
	}

	ackRecovery(t, c, 1, 0)
	if c.cubicState != prior || c.RecoveryStats().CongestionUndos != 1 {
		t.Fatalf("CUBIC state %+v, want %+v after undo; stats %+v", c.cubicState, prior, c.RecoveryStats())
	}
	if c.inFlight != 0 || s.retries != 2 || h.retries != 1 {
		t.Fatal("undo changed bytes in flight or queued retransmissions")
	}
}

func TestUndoKeepsEarlierReduction(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 4, 4
	c.now = 30 * recoveryMS
	c.detectLoss(2)
	first := c.cubicState

	recordRecoveryPacket(c, 2, 4, c.now+1)
	s.next, s.largestAck = 8, 8
	c.now += 31 * recoveryMS
	c.detectLoss(2)
	second := c.cubicState

	ackRecovery(t, c, 2, 0)
	if c.cubicState != second || c.RecoveryStats().CongestionUndos != 0 {
		t.Fatal("ACK for the first loss undid the newer event")
	}
	ackRecovery(t, c, 2, 4)
	if c.cubicState != first || c.RecoveryStats().CongestionUndos != 1 {
		t.Fatal("undo failed to preserve the first event's reduction")
	}
}

func TestUndoKeepsLargerCurrentWindow(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 4, 4
	c.now = 30 * recoveryMS
	c.detectLoss(2)

	c.cwnd = 13000
	current := c.cubicState
	ackRecovery(t, c, 2, 0)
	if c.cubicState != current || c.RecoveryStats().CongestionUndos != 0 {
		t.Fatal("undo replaced the current CUBIC state after the window grew")
	}
}

func TestPersistentCongestionInvalidatesUndo(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	recordRecoveryPacket(c, 2, 1, 100*recoveryMS)
	s.next, s.largestAck = 5, 5
	c.now = 135 * recoveryMS
	c.detectLoss(2)
	if c.cwnd != 2*c.MaxUDPPayloadSize() || c.minRTT != 0 {
		t.Fatal("loss run did not declare persistent congestion")
	}

	ackRecovery(t, c, 2, 0, 1)
	if c.cwnd != 2*c.MaxUDPPayloadSize() || c.RecoveryStats().CongestionUndos != 0 || c.RecoveryStats().SpuriousLosses != 2 {
		t.Fatalf("late ACKs changed the collapsed window to %d; stats %+v", c.cwnd, c.RecoveryStats())
	}
}

func TestUndoRequiresRetainedLossHistory(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	recordRecoveryPacket(c, 2, 1, 0)
	s.next, s.largestAck = 5, 5
	c.now = 30 * recoveryMS
	c.detectLoss(2)
	reduced := c.cubicState

	// The history ring has overwritten packet zero.
	s.next, s.historyFloor = uint64(len(s.history)+1), 1
	*s.previous(0) = packetHistory{}
	ackRecovery(t, c, 2, 0, 1)
	if c.cubicState != reduced || c.RecoveryStats().CongestionUndos != 0 || c.RecoveryStats().SpuriousLosses != 1 {
		t.Fatalf("incomplete history led to an undo; stats %+v", c.RecoveryStats())
	}
}

func TestCEReportInvalidatesUndo(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next, s.largestAck = 4, 4
	c.now = 30 * recoveryMS
	c.detectLoss(2)
	reduced := c.cubicState

	// The late ACK also reports CE.
	ackRecoveryECN(t, c, 2, 2, 0)
	if c.cubicState != reduced || c.RecoveryStats().CongestionUndos != 0 {
		t.Fatal("an ACK reporting new CE undid the active congestion event")
	}

	recordRecoveryPacket(c, 2, 4, c.now+1)
	s.next, s.largestAck = 9, 9
	c.now += 31 * recoveryMS
	c.detectLoss(2)
	// Lower and unchanged counts cannot veto undo for a later loss.
	ackRecoveryECN(t, c, 2, 1, 5)
	ackRecoveryECN(t, c, 2, 2, 4)
	if c.cubicState != reduced || c.RecoveryStats().CongestionUndos != 1 {
		t.Fatal("a repeated CE count prevented undo of a later spurious reduction")
	}
}

func TestCEReportWithNewCongestionEvent(t *testing.T) {
	c := recoveryConn()
	s := &c.spaces[2]
	recordRecoveryPacket(c, 2, 0, 0)
	s.next = 4
	*s.previous(3) = packetHistory{eliciting: true}
	c.now = 30 * recoveryMS
	ackRecoveryECN(t, c, 2, 1, 3)

	reduced := c.cubicState
	ackRecovery(t, c, 2, 0)
	if reduced.cwnd >= 12000 || c.cubicState != reduced || c.RecoveryStats().CongestionUndos != 0 {
		t.Fatalf("undo changed reduction from ACK with new CE; state %+v, stats %+v", c.cubicState, c.RecoveryStats())
	}
}

func TestLossQueuesAnotherFlightWhileRetransmissionsArePending(t *testing.T) {
	c := recoveryConn()
	c.senderStats = new(senderStats)
	s := &c.spaces[2]
	for range sentPacketLimit {
		s.retry[s.retries] = segment{kind: 8, length: 1, offset: uint64(s.retries)}
		s.retries++
	}
	const flight = sentPacketLimit - 2
	for pn := range uint64(flight) {
		recordRecoveryPacket(c, 2, pn, 0)
		s.sent[pn].body = segment{kind: 8, length: 1, offset: sentPacketLimit + pn}
	}
	s.next++
	s.largestAck = s.next
	c.now = c.lossDelay(s)
	c.detectLoss(2)
	if c.Err() != nil || s.active != 0 || c.inFlight != 0 || s.retries != sentPacketLimit+flight {
		t.Fatalf("after losing a flight with pending retries: err=%v, active=%d, flight bytes=%d, retries=%d",
			c.Err(), s.active, c.inFlight, s.retries)
	}
	if stats, _ := c.SenderStats(); stats.PeakRetransmissionQueue != s.retries {
		t.Fatalf("peak retransmission queue %d, want %d", stats.PeakRetransmissionQueue, s.retries)
	}
}

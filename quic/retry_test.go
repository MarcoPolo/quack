package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

func TestRetryReplaysFragmentedClientHello(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ackFirst bool
	}{
		{name: "unacknowledged"},
		{name: "first fragment acknowledged", ackFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			server.RequireRetry = true
			p := newFeaturePair(t, client, server)
			c := p.client
			s := &c.spaces[0]

			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n != 2 || s.active != 2 {
				t.Fatalf("first flight sent %d datagrams, want two", n)
			}
			hello := bytes.Clone(s.cryptoOut[:s.cryptoWrite])
			firstEnd := uint64(s.sent[0].body.length)
			p.receiveServer(2)
			var retryWire [2][MaxDatagramSize]byte
			retries := []AddressedDatagram{
				{Datagram: Datagram{Data: retryWire[0][:0]}},
				{Datagram: Datagram{Data: retryWire[1][:0]}},
			}
			if n := p.endpoint.Send(p.now, retries); n != 2 {
				t.Fatalf("server sent %d datagrams, want two stateless Retries", n)
			}
			retry := retries[0].Data
			off, _, retryID, ok := longHeader(retry)
			if !ok || len(retry) <= off+16 || packetKind(retry[0], Version1) != 3 {
				t.Fatal("missing Retry")
			}
			token := retry[off : len(retry)-16]

			if tc.ackFirst {
				// Inject the ACK at the recovery layer. A wire ACK would arrive
				// in a server Initial, which makes any later Retry ineligible.
				c.setTime(20 * recoveryMS)
				ackRecovery(t, c, 0, 0)
				if s.cryptoUnacked.next(0, s.cryptoWrite, true) != firstEnd || firstEnd == 0 || firstEnd >= s.cryptoWrite {
					t.Fatal("pre-Retry ACK did not retire the first fragment")
				}
			}
			p.now = c.NextTimeout()
			c.HandleTimeout(p.now)
			p.prepare()
			if n := c.Send(p.now, p.packets[:1]); n != 1 || c.ptoCount == 0 || c.probes[0] == 0 || s.cryptoProbeFrom == 0 {
				t.Fatal("expected one pre-Retry probe sent and another pending")
			}
			// Leave a CRYPTO retransmission pending alongside the probe.
			s.retryCrypto(firstEnd, s.cryptoWrite-firstEnd)

			nextPN, stats := s.next, c.RecoveryStats()
			if err := c.Receive(p.now, []Datagram{{Data: retry}}); err != nil {
				t.Fatal(err)
			}
			if !c.RetryReceived() || s.next != nextPN || s.active != 0 || s.retries != 0 ||
				c.inFlight != 0 || c.probes != [3]uint8{} || c.ptoCount != 0 ||
				c.RecoveryStats() != stats || c.srtt != 0 || c.cwnd != initialCwnd(c.PLPMTU()) {
				t.Fatal("Retry did not discard the old flight and reset recovery")
			}
			// An ACK for a pre-Retry packet cannot retire any of the replay.
			ackRecovery(t, c, 0, nextPN-1)
			if s.recv.n != 0 || s.ack || s.ackCount != 0 || s.largestAck != nextPN {
				t.Fatal("old Initial ACK state carried across Retry")
			}

			p.prepare()
			n := c.Send(p.now, p.packets[:])
			if n != 2 {
				t.Fatalf("post-Retry flight sent %d datagrams, want two", n)
			}
			secret, _ := initialSecretsVersion(retryID, Version1)
			var key packetKey
			if err := key.initVersion(tls.TLS_AES_128_GCM_SHA256, secret, Version1); err != nil {
				t.Fatal(err)
			}
			var offset uint64
			for i, d := range p.packets[:n] {
				offset = checkRetryInitial(t, d.Data, &key, retryID, c.LocalID(), token, hello, nextPN+uint64(i), offset)
			}
			if offset != uint64(len(hello)) {
				t.Fatalf("replayed %d of %d ClientHello bytes", offset, len(hello))
			}
			if err := c.Receive(p.now, []Datagram{retries[1].Datagram}); err != nil ||
				!bytes.Equal(c.initialDestination(), retryID) || s.active != n {
				t.Fatalf("client acted on a second valid Retry: %v", err)
			}
			pto := c.NextTimeout()
			if want := p.now + 3*initialRTT; pto != want {
				t.Fatalf("post-Retry PTO at %v, want %v", pto, want)
			}
			var extra [MaxDatagramSize]byte
			c.HandleTimeout(pto - 1)
			if n := c.Send(pto-1, []Datagram{{Data: extra[:0]}}); n != 0 {
				t.Fatalf("sent %d more datagrams before PTO", n)
			}

			p.now = pto - 1
			p.receiveServer(n)
			finishFeatureHandshake(p)
			if !p.server.RetryValidated() {
				t.Fatal("server did not confirm the handshake on the retried path")
			}
		})
	}
}

func checkRetryInitial(t *testing.T, b []byte, key *packetKey, dcid, scid, token, hello []byte, pn, offset uint64) uint64 {
	t.Helper()
	off, dst, src, ok := longHeader(b)
	if !ok || binary.BigEndian.Uint32(b[1:5]) != Version1 || packetKind(b[0], Version1) != 0 ||
		len(b) < minInitialSize || !bytes.Equal(dst, dcid) || !bytes.Equal(src, scid) {
		t.Fatalf("packet %d is missing a padded Initial with the Retry destination and original source CID", pn)
	}
	r := reader{b: b[off:]}
	gotToken := r.take(r.v())
	length := r.v()
	if r.bad || !bytes.Equal(gotToken, token) || length < 20 || length != uint64(len(r.b)) {
		t.Fatalf("packet %d has an incorrect Retry token or Initial length", pn)
	}
	off = len(b) - len(r.b)
	header := bytes.Clone(b[:off+4])
	mask := key.headerMask(b[off+4 : off+20])
	header[0] ^= mask[0] & 0xf
	pnLen := int(header[0]&3) + 1
	var gotPN uint64
	for i := range pnLen {
		header[off+i] ^= mask[i+1]
		gotPN = gotPN<<8 | uint64(header[off+i])
	}
	if gotPN != pn {
		t.Fatalf("replayed packet number %d, want %d", gotPN, pn)
	}
	header = header[:off+pnLen]
	plain, err := key.aead.Open(nil, key.packetNonce(pn), b[len(header):], header)
	if err != nil {
		t.Fatal(err)
	}
	r = reader{b: plain}
	for len(r.b) > 0 {
		kind := r.v()
		if r.bad {
			t.Fatal("truncated frame type")
		}
		switch kind {
		case 0: // PADDING.
		case 6: // CRYPTO.
			start := r.v()
			data := r.take(r.v())
			end := start + uint64(len(data))
			if r.bad || start != offset || end > uint64(len(hello)) || !bytes.Equal(data, hello[start:end]) {
				t.Fatalf("replayed CRYPTO at [%d,%d), want original ClientHello bytes starting at %d", start, end, offset)
			}
			offset = end
		default:
			t.Fatalf("unexpected frame %#x after Retry", kind)
		}
	}
	return offset
}

func TestRetryIgnoredAfterServerInitialACK(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	server.RequireRetry = true
	p := newFeaturePair(t, client, server)
	p.prepare()
	if n := p.client.Send(p.now, p.packets[:]); n != 2 {
		t.Fatalf("first flight sent %d datagrams, want two", n)
	}
	p.receiveServer(1)
	var retryWire [MaxDatagramSize]byte
	retry := []AddressedDatagram{{Datagram: Datagram{Data: retryWire[:0]}}}
	if n := p.endpoint.Send(p.now, retry); n != 1 {
		t.Fatalf("sent %d datagrams, want one Retry", n)
	}

	// Deliver only the first fragment to a server that proceeds without
	// Retry. It can send an Initial ACK before it can produce a ServerHello.
	var err error
	p.server, err = NewServer(server, p.packets[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.server.Close() })
	if err := p.server.Receive(p.now, p.packets[:1]); err != nil {
		t.Fatal(err)
	}
	var ack [MaxDatagramSize]byte
	acks := []Datagram{{Data: ack[:0]}}
	p.now += 20 * recoveryMS
	if n := p.server.Send(p.now, acks); n != 1 {
		t.Fatalf("sent %d datagrams, want one Initial ACK", n)
	}
	if err := p.client.Receive(p.now, acks); err != nil {
		t.Fatal(err)
	}
	s := &p.client.spaces[0]
	if s.ackedThrough != 1 || s.active != 1 || p.client.Ready() {
		t.Fatal("server did not acknowledge only the first Initial")
	}
	if err := p.client.Receive(p.now, []Datagram{retry[0].Datagram}); err != nil || p.client.RetryReceived() ||
		s.ackedThrough != 1 || s.active != 1 {
		t.Fatalf("client acted on a Retry after processing a server Initial: %v", err)
	}
	if err := p.server.Receive(p.now, p.packets[1:2]); err != nil {
		t.Fatal(err)
	}
	p.endpoint = nil
	for range 100 {
		p.exchange()
		if p.client.Confirmed() && p.server.Confirmed() {
			return
		}
	}
	t.Fatal("handshake did not complete after ignoring Retry")
}

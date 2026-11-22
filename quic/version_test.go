package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

// RFC 9369, Appendices A.3 and A.4.
func TestV2ServerInitialAndRetryVectors(t *testing.T) {
	cid := hexBytes(t, "8394c8f03e515708")
	_, secret := initialSecretsVersion(cid, Version2)
	var k packetKey
	if err := k.initVersion(tls.TLS_AES_128_GCM_SHA256, secret, Version2); err != nil {
		t.Fatal(err)
	}
	header := hexBytes(t, "d16b3343cf0008f067a5502a4262b50040750001")
	payload := hexBytes(t, `
		02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
		88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
		0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
		020304`)
	packet := k.aead.Seal(bytes.Clone(header), k.packetNonce(1), payload, header)
	mask := k.headerMask(packet[len(header)+2 : len(header)+18])
	expectHex(t, "server Initial header mask", mask[:5], "4dd92e91ea")
	packet[0] ^= mask[0] & 0xf
	packet[len(header)-2] ^= mask[1]
	packet[len(header)-1] ^= mask[2]
	expectHex(t, "protected server Initial", packet, `
		dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
		baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
		f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
		c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
		4bed8521e2e140`)
	expectHex(t, "Retry tag", retryTag(cid, hexBytes(t, "cf6b3343cf0008f067a5502a4262b5746f6b656e")),
		"c8646ce8bfe33952d955543665dcc7b6")
	for kind, first := range []byte{0xd0, 0xe0, 0xf0, 0xc0} {
		if longFirst(byte(kind), 0, Version2) != first || packetKind(first, Version2) != byte(kind) {
			t.Fatalf("incorrect v2 long header mapping for kind %d", kind)
		}
	}
}

func TestV2Handshake(t *testing.T) {
	for _, scenario := range []struct {
		name                    string
		direct, retry, serverV2 bool
		want                    uint32
	}{
		{"compatible", false, false, true, Version2},
		{"compatible after Retry", false, true, true, Version2},
		{"direct with Retry", true, true, true, Version2},
		{"v1 server", false, false, false, Version1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.EnableVersion2, client.StartVersion2 = true, scenario.direct
			server.EnableVersion2, server.RequireRetry = scenario.serverV2, scenario.retry
			p := newFeaturePair(t, client, server)
			finishFeatureHandshake(p)
			if p.client.Version() != scenario.want || p.server.Version() != scenario.want || p.client.RetryReceived() != scenario.retry {
				t.Fatalf("client version %#x, server version %#x, Retry %t", p.client.Version(), p.server.Version(), p.client.RetryReceived())
			}
		})
	}
}

func TestV2HelloRetryRequestWithFragmentedClientHello(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, server.EnableVersion2 = true, true
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
	server.TLS.CurvePreferences = []tls.CurveID{tls.CurveP256}
	p := newFeaturePair(t, client, server)
	p.prepare()
	s := &p.client.spaces[0]
	end := s.cryptoWrite
	var start uint64
	for i, limit := range []uint64{end / 3, 2 * end / 3, end} {
		s.cryptoWrite = limit
		d := &p.packets[i]
		pn := s.next
		n := p.client.sendPacket(0, d.Data[:0:minInitialSize], false, nil, false, 0)
		if n != minInitialSize || s.previous(pn).crypto != (cryptoSpan{uint16(start), uint16(limit - start)}) {
			t.Fatalf("could not encode ClientHello fragment %d", i)
		}
		d.Data = d.Data[:n]
		start = limit
	}
	fragments := p.packets[:3]
	for _, i := range []int{0, 2, 1} {
		p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: fragments[i], Addr: p.peer}})
		for p.server = range p.endpoint.Connections() {
		}
		if p.server == nil {
			t.Fatal("server did not accept Initial fragment")
		}
		if i != 1 {
			if p.server.spaces[0].cryptoWrite != 0 {
				t.Fatal("server produced CRYPTO before reassembling the ClientHello")
			}
			var buf [DatagramSize]byte
			out := []AddressedDatagram{{Datagram: Datagram{Data: buf[:0]}}}
			if n := p.endpoint.Send(p.now, out); n != 1 || binary.BigEndian.Uint32(out[0].Data[1:5]) != Version1 {
				t.Fatal("server did not acknowledge the incomplete ClientHello in v1")
			}
			if err := p.client.Receive(p.now, []Datagram{out[0].Datagram}); err != nil {
				t.Fatal(err)
			}
		}
	}
	initial := &p.server.spaces[0]
	hrrRandom := hexBytes(t, "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	if initial.cryptoWrite < 38 || !bytes.Equal(initial.cryptoOut[6:38], hrrRandom) {
		t.Fatal("server did not produce a TLS HelloRetryRequest")
	}
	p.sendServer()
	if p.client.Version() != Version2 || p.server.Version() != Version2 {
		t.Fatalf("HelloRetryRequest used the wrong version: client %#x, server %#x", p.client.Version(), p.server.Version())
	}
	if s.next != 3 || s.ackedThrough != 3 || s.cryptoUnacked.next(0, end, true) != end || s.cryptoPendingFrom != end {
		t.Fatal("version switch did not preserve packet numbers and retire the fragmented ClientHello")
	}
	finishFeatureHandshake(p)
}

func TestV2HelloRetryRequestSurvivesLossOfFirstProbe(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, server.EnableVersion2 = true, true
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
	server.TLS.CurvePreferences = []tls.CurveID{tls.CurveP256}
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil {
		t.Fatal("server did not accept ClientHello")
	}
	c := p.server
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 1 || binary.BigEndian.Uint32(p.packets[0].Data[1:5]) != Version2 {
		t.Fatalf("first server flight sent %d datagrams, want one v2 Initial", n)
	}
	initial := &c.spaces[0]
	hrr := initial.sent[0].body
	if hrr.kind != 6 || hrr.offset != 0 || uint64(hrr.length) != initial.cryptoWrite || c.spaces[1].tx.aead != nil {
		t.Fatal("expected a complete HelloRetryRequest and no Handshake data")
	}

	// Drop the first flight and the first PTO datagram. The second probe
	// must recover the HRR so the client can send its second ClientHello.
	p.now = c.NextTimeout()
	c.HandleTimeout(p.now)
	p.prepare()
	firstProbe := initial.next
	if n := c.Send(p.now, p.packets[:]); n != 2 {
		t.Fatalf("PTO sent %d datagrams, want two", n)
	}
	for i, d := range p.packets[:2] {
		if binary.BigEndian.Uint32(d.Data[1:5]) != Version2 || initial.previous(firstProbe+uint64(i)).crypto.length != hrr.length {
			t.Fatalf("probe %d did not carry the full v2 HelloRetryRequest", i+1)
		}
	}
	if err := p.client.Receive(p.now, p.packets[1:2]); err != nil {
		t.Fatal(err)
	}
	p.sendClient()
	if p.client.Version() != Version2 || initial.cryptoPendingFrom != uint64(hrr.length) || initial.cryptoWrite <= uint64(hrr.length) ||
		initial.cryptoUnacked.next(0, initial.cryptoWrite, true) != uint64(hrr.length) {
		t.Fatal("the second probe did not advance the handshake and retire the acknowledged HelloRetryRequest")
	}
	finishFeatureHandshake(p)
}

func TestVersionInformationValidation(t *testing.T) {
	for _, tc := range []struct {
		data string
		want error
	}{
		{"", errTransportParameter},
		{"000000", errTransportParameter},
		{"0000000100", errTransportParameter},
		{"000000010000000101", errTransportParameter},
		{"00000001", errTransportParameter},
		{"000000016b3343cf", errTransportParameter},
		{"0000000100000000", errTransportParameter},
		{"0000000000000001", errTransportParameter},
		{"6b3343cf00000001", errVersionNegotiation},
	} {
		c := Conn{server: true, versions: versionState{original: Version1, current: Version1, enabled: true}}
		if err := c.peerVersionInformation(hexBytes(t, tc.data)); err != tc.want {
			t.Errorf("client parameter %q: error = %v, want %v", tc.data, err, tc.want)
		}
	}
	for _, versions := range []versionState{
		{original: Version1, current: Version2, enabled: true},
		{original: Version2, current: Version1, enabled: true},
		{original: Version2, current: Version2, enabled: true},
	} {
		c := Conn{versions: versions}
		if err := c.peerParameters(nil); err != errVersionNegotiation {
			t.Fatalf("accepted missing version information for %#x -> %#x: %v", versions.original, versions.current, err)
		}
	}
	c := Conn{versions: versionState{original: Version1, current: Version2, enabled: true}}
	if err := c.peerVersionInformation(nil); err != errVersionNegotiation {
		t.Fatalf("v2 parse error = %v, want %v", err, errVersionNegotiation)
	}
	if err := c.peerVersionInformation(binary.BigEndian.AppendUint32(nil, Version1)); err != errVersionNegotiation {
		t.Fatalf("accepted a v1 parameter during v2 handshake: %v", err)
	}
}

func TestV2TicketUsesNegotiatedVersion(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, client.EnableSessions, client.AllowEarlyData = true, true, true
	server.EnableVersion2, server.EnableSessions, server.AllowEarlyData = true, true, true
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	server.TLS.SetSessionTicketKeys([][32]byte{{1}})

	first := newFeaturePair(t, client, server)
	finishFeatureHandshake(first)
	if first.client.Version() != Version2 {
		t.Fatal("priming connection did not negotiate v2")
	}
	if _, ok := client.TLS.ClientSessionCache.Get("localhost"); ok {
		t.Fatal("v2 ticket was stored under a v1 cache key")
	}

	client.StartVersion2 = true
	resumed := newFeaturePair(t, client, server)
	if !resumed.client.EarlyReady() {
		t.Fatal("v2 ticket did not restore early-data keys")
	}
	finishFeatureHandshake(resumed)
	if !resumed.client.SessionInfo().Resumed || !resumed.server.SessionInfo().Resumed {
		t.Fatal("v2 session did not resume")
	}
}

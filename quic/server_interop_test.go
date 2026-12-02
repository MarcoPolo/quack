package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

func TestServerFragmentedHybridClientHello(t *testing.T) {
	client, server := featureConfigs(t)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	server.TLS.CurvePreferences = client.TLS.CurvePreferences
	p := newFeaturePair(t, client, server)
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	if n < 2 || p.client.spaces[0].cryptoWrite <= minInitialSize {
		t.Fatalf("expected fragmented ClientHello, got %d datagrams", n)
	}
	for i, d := range p.packets[:n] {
		if len(d.Data) != minInitialSize {
			t.Fatalf("Initial %d has size %d", i, len(d.Data))
		}
		p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: d, Addr: p.peer}})
		for p.server = range p.endpoint.Connections() {
		}
		if p.server == nil || (p.server.CanSend1RTT() != (i == n-1)) {
			t.Fatalf("unexpected handshake progress after Initial %d of %d", i+1, n)
		}
	}
	finishFeatureHandshake(p)
}

func TestServerCoalescedInitialAndEarlyData(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	server.EarlyDataReplayCache = new(EarlyDataReplayCache)
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	client.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
	server.TLS.SetSessionTicketKeys([][32]byte{{1}})
	first := newFeaturePair(t, client, server)
	finishFeatureHandshake(first)

	p := newFeaturePair(t, client, server)
	if !p.client.EarlyReady() {
		t.Fatal("client has no early-data ticket")
	}
	id := openResetTestStream(t, p.client)
	const request = "GET /early\r\n"
	writeResetTestStream(t, p.client, id, request, true)
	p.prepare()
	n := p.client.Send(p.now, p.packets[:])
	if n != 2 || packetKind(p.packets[0].Data[0], Version1) != 0 || packetKind(p.packets[1].Data[0], Version1) != 1 {
		t.Fatalf("expected Initial and 0-RTT packets, got %d datagrams", n)
	}
	payload := append(bytes.Clone(p.packets[0].Data), p.packets[1].Data...)
	if len(payload) > DatagramSize {
		t.Fatal("coalesced packet exceeds endpoint receive limit")
	}
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: Datagram{Data: payload}, Addr: p.peer}})
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil || p.server.Ready() || !p.server.EarlyDataAccepted() || !p.server.StreamReceivedEarlyData(id) {
		t.Fatal("coalesced 0-RTT was not processed in the Initial datagram")
	}
	var buf [32]byte
	if n, fin := p.server.Read(id, buf[:]); !fin || string(buf[:n]) != request {
		t.Fatalf("read %q, FIN=%t", buf[:n], fin)
	}
	finishFeatureHandshake(p)
}

func TestServerIgnoresUnnegotiatedClientTransportParameters(t *testing.T) {
	const greaseBit = 0x2ab2
	const minAckDelay = 0xff04de1b
	c := &Conn{server: true, versions: versionState{original: Version1, current: Version1}}
	c.setInitialPeerCID([]byte("client"))
	params := append([]byte{15, 6}, "client"...)
	appendParam := func(id uint64, data []byte) {
		params = varint(params, id)
		params = varint(params, uint64(len(data)))
		params = append(params, data...)
	}
	appendParam(greaseBit, nil)
	appendParam(minAckDelay, varint(nil, 1000))
	appendParam(31*13+27, []byte{1, 2, 3}) // Reserved transport parameter ID.
	appendParam(0x1234, []byte{0x40})      // Unknown parameter with opaque bytes.
	versions := binary.BigEndian.AppendUint32(nil, Version1)
	appendParam(versionInformation, binary.BigEndian.AppendUint32(versions, Version2))
	appendParam(3, varint(nil, 1232))
	if err := c.peerParameters(params); err != nil || c.peerPayload != 1232 || c.Version() != Version1 {
		t.Fatalf("client parameters: version=%#x payload=%d err=%v", c.Version(), c.peerPayload, err)
	}
	r := reader{b: c.parameters()}
	for len(r.b) != 0 && !r.bad {
		id := r.v()
		r.take(r.v())
		if id == greaseBit || id == minAckDelay || id == versionInformation {
			t.Fatalf("server unexpectedly advertised transport parameter %#x", id)
		}
	}
}

func TestServerACKsPaddedPing(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	s := &p.client.spaces[2]
	pn := s.next
	payload := make([]byte, 1200-1-endpointCIDLen-4-16)
	payload[0] = 1
	packet := streamControlPacket(p.now, p.client, payload)
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: packet, Addr: p.peer}})
	server := &p.server.spaces[2]
	if server.largestEliciting != pn+1 || !server.recv.contains(pn) || p.server.State() != Active {
		t.Fatal("server did not accept padded PING as ack-eliciting")
	}
	p.now = max(p.now, server.ackAt)
	p.sendServer()
	if s.largestAck < pn+1 {
		t.Fatal("server did not acknowledge PING")
	}
}

func TestServerRespectsPeerPayloadAndPLPMTU(t *testing.T) {
	const peerLimit = 1232
	for _, pathLimit := range []int{1200, 1400} {
		p := newCorePair(t, true, peerLimit, DatagramSize)
		p.server.resetPMTU()
		p.drop = func(fromClient bool, d Datagram) bool {
			if !fromClient && (len(d.Data) > peerLimit ||
				d.probeOwner == nil && len(d.Data) > p.server.PLPMTU()) {
				t.Fatalf("server sent %d bytes with peer limit %d and PLPMTU %d", len(d.Data), peerLimit, p.server.PLPMTU())
			}
			return len(d.Data) > pathLimit
		}
		for range 100 {
			if p.server.mtu.state == pmtuComplete {
				break
			}
			p.pmtuStep()
		}
		if want := min(peerLimit, pathLimit); p.server.mtu.state != pmtuComplete || p.server.PLPMTU() != want {
			t.Fatalf("path limit %d: PLPMTU=%d, state=%v, want %d", pathLimit, p.server.PLPMTU(), p.server.mtu.state, want)
		}
		id := openResetTestStream(t, p.client)
		writeResetTestStream(t, p.client, id, "request", true)
		p.exchange()
		payload := bytes.Repeat([]byte{'a'}, 4*peerLimit)
		if _, err := p.server.Write(id, payload, true); err != nil {
			t.Fatal(err)
		}
		var got []byte
		var buf [peerLimit]byte
		for range 100 {
			p.exchange()
			n, fin := p.client.Read(id, buf[:])
			got = append(got, buf[:n]...)
			if fin {
				break
			}
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("path limit %d: received %d of %d bytes", pathLimit, len(got), len(payload))
		}
	}
}

func TestServerSendsApplicationFlightWithRemainingAmplificationCredit(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	c := p.server
	if c == nil || c.Ready() || !c.CanSend1RTT() || c.validated {
		t.Fatal("expected an unvalidated server with application write keys")
	}
	p.prepare()
	c.Send(p.now, p.packets[:])
	if c.spaces[1].hasPendingCrypto() {
		t.Fatal("expected the handshake flight to fit")
	}
	id, err := c.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(id, []byte("server application settings"), false); err != nil {
		t.Fatal(err)
	}
	const credit = 256
	c.sentBytes = 3*c.receivedBytes - credit
	p.prepare()
	if n := c.Send(p.now, p.packets[:]); n != 1 || len(p.packets[0].Data) > credit ||
		p.packets[0].Data[0]&0x80 != 0 || c.sentBytes > 3*c.receivedBytes {
		t.Fatalf("sent %d packets, first length %d, with %d bytes of remaining credit", n, len(p.packets[0].Data), credit)
	}
}

package quic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func newCIDTestFrame(sequence, retirePriorTo uint64, id []byte, token [16]byte) []byte {
	return appendCIDTestFrame(nil, sequence, retirePriorTo, id, token)
}

func appendCIDTestFrame(b []byte, sequence, retirePriorTo uint64, id []byte, token [16]byte) []byte {
	b = varint(append(b, 0x18), sequence)
	b = varint(b, retirePriorTo)
	b = append(b, byte(len(id)))
	b = append(b, id...)
	return append(b, token[:]...)
}

func TestPeerCIDClientRotation(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	initial := bytes.Clone(server.LocalID())
	replacement := []byte("server-rotation-cid!")
	announce := func(sequence, retirePriorTo uint64, id []byte) {
		t.Helper()
		if err := receiveStreamControl(p.now, server, client, newCIDTestFrame(sequence, retirePriorTo, id, [16]byte{byte(sequence)})); err != nil {
			t.Fatal(err)
		}
	}
	announce(3, 0, replacement)
	if !bytes.Equal(client.remote[:client.remoteLen], initial) {
		t.Fatal("receiving a spare changed the DCID")
	}
	announce(3, 3, replacement)
	if !bytes.Equal(client.remote[:client.remoteLen], replacement) {
		t.Fatalf("DCID = %x, want %x", client.remote[:client.remoteLen], replacement)
	}

	sendRetirement := func(want uint64) uint64 {
		t.Helper()
		p.now = max(p.now, client.pacing.next)
		p.prepare()
		s := &client.spaces[2]
		pn := s.next
		if client.Send(p.now, p.packets[:1]) != 1 {
			t.Fatalf("missing RETIRE_CONNECTION_ID for %d", want)
		}
		d := p.packets[0].Data
		off := 1 + len(replacement)
		if !bytes.Equal(d[1:off], replacement) {
			t.Fatalf("retirement sent with DCID %x", d[1:off])
		}
		header := bytes.Clone(d[:off+4])
		mask := s.tx.headerMask(d[off+4 : off+20])
		header[0] ^= mask[0] & 0x1f
		for i := range 4 {
			header[off+i] ^= mask[i+1]
		}
		plain, err := s.tx.aead.Open(nil, s.tx.packetNonce(pn), d[off+4:], header)
		if err != nil || !bytes.HasSuffix(plain, streamControlFrame(0x19, want)) {
			t.Fatalf("retirement packet payload = %x, err = %v, want RETIRE_CONNECTION_ID %d", plain, err, want)
		}
		return pn
	}

	first := sendRetirement(0) // Drop the first copy.
	deadline, space, loss := client.deadline()
	if deadline == Never || space != 2 || loss {
		t.Fatalf("retirement PTO = (%d, %d, %t)", deadline, space, loss)
	}
	p.now = deadline
	client.HandleTimeout(p.now)
	retry := sendRetirement(0)
	ackRecovery(t, client, 2, first, retry)
	if client.Pending() {
		t.Fatal("ACK did not clear retirement")
	}

	// A previously unseen CID below the highest Retire Prior To is retired
	// immediately, and duplicates before and after the ACK need no new frame.
	late := []byte("late CID")
	announce(1, 1, late)
	announce(1, 0, late)
	first = sendRetirement(1)
	s := &client.spaces[2]
	p.now = max(p.now+client.lossDelay(s), client.pacing.next)
	client.keyUpdatePing = true
	p.prepare()
	ping := s.next
	if client.Send(p.now, p.packets[:1]) != 1 {
		t.Fatal("missing PING to trigger loss")
	}
	ackRecovery(t, client, 2, ping)
	retry = sendRetirement(1)
	body := s.sent[s.active-1].body
	ackRecovery(t, client, 2, first) // The original ACK arrives after loss was declared.
	if client.peerCIDs.retirementPending(body) {
		t.Fatal("late ACK did not complete retirement")
	}
	ackRecovery(t, client, 2, retry)
	announce(1, 1, late)

	// This test peer routes the newly issued CID from this point onward.
	server.localLen = copy(server.local[:], replacement)
	checkPeerCIDTransfer(p)
}

func TestPeerCIDServerRotation(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	spare := client.clientCIDs.entries[1]
	frame := newCIDTestFrame(spare.sequence, spare.sequence, spare.id[:], spare.token)
	if err := receiveStreamControl(p.now, client, server, frame); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(server.remote[:server.remoteLen], spare.id[:]) {
		t.Fatalf("server DCID = %x, want spare %x", server.remote[:server.remoteLen], spare.id)
	}
	checkPeerCIDTransfer(p)
	if client.clientCID(0) != nil {
		t.Fatal("client never received RETIRE_CONNECTION_ID for its initial CID")
	}
}

func checkPeerCIDTransfer(p *corePair) {
	p.t.Helper()
	id := openResetTestStream(p.t, p.client)
	writeResetTestStream(p.t, p.client, id, "request", true)
	p.exchange()
	var data [16]byte
	if n, fin := p.server.Read(id, data[:]); !fin || string(data[:n]) != "request" {
		p.t.Fatalf("request = (%q, %t)", data[:n], fin)
	}
	writeResetTestStream(p.t, p.server, id, "response", true)
	p.exchange()
	if n, fin := p.client.Read(id, data[:]); !fin || string(data[:n]) != "response" {
		p.t.Fatalf("response = (%q, %t)", data[:n], fin)
	}
}

func TestPeerCIDTransportErrors(t *testing.T) {
	first := newCIDTestFrame(1, 0, []byte("spare"), [16]byte{1})
	for _, tc := range []struct {
		name string
		pre  []byte
		bad  []byte
		code uint64
	}{
		{"limit", first, newCIDTestFrame(2, 0, []byte("third"), [16]byte{2}), 9},
		{"retire prior to exceeds sequence", nil, newCIDTestFrame(1, 2, []byte("spare"), [16]byte{1}), 7},
		{"conflicting CID", first, newCIDTestFrame(1, 0, []byte("other"), [16]byte{1}), 10},
		{"conflicting token", first, newCIDTestFrame(1, 0, []byte("spare"), [16]byte{2}), 10},
		{"empty CID", nil, newCIDTestFrame(1, 0, nil, [16]byte{1}), 7},
		{"long CID", nil, newCIDTestFrame(1, 0, make([]byte, 21), [16]byte{1}), 7},
		{"truncated token", nil, first[:len(first)-1], 7},
		{"truncated retirement", nil, []byte{0x19, 0x40}, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			if tc.pre != nil {
				if err := receiveStreamControl(p.now, p.server, p.client, tc.pre); err != nil {
					t.Fatal(err)
				}
			}
			if err := receiveStreamControl(p.now, p.server, p.client, tc.bad); err == nil {
				t.Fatal("expected a transport error")
			}
			p.sendClient()
			var close *PeerClose
			if !errors.As(p.server.Err(), &close) || close.Application || close.Code != tc.code {
				t.Fatalf("peer close = %#v, want transport code %#x", close, tc.code)
			}
		})
	}
}

func TestPeerCIDLimitTransportParameter(t *testing.T) {
	// Use the server's parser with the required initial_source_connection_id.
	for _, value := range [][]byte{{0}, {1}, {}, {0x40}, {2, 0}} {
		c := Conn{server: true}
		p := append([]byte{15, 0, 14, byte(len(value))}, value...)
		if err := c.peerParameters(p); err != errTransportParameter {
			t.Errorf("active_connection_id_limit %x: error = %v, want TRANSPORT_PARAMETER_ERROR", value, err)
		}
	}
	for _, tc := range []struct {
		param []byte
		limit uint64
	}{{nil, 2}, {[]byte{14, 1, 2}, 2}, {[]byte{14, 1, 3}, 3}, {[]byte{14, 2, 0x41, 0}, 256}} {
		c := Conn{server: true}
		p := append([]byte{15, 0}, tc.param...)
		if err := c.peerParameters(p); err != nil || c.peerActiveConnectionIDLimit() != tc.limit {
			t.Errorf("parameter %x: limit = %d, err = %v, want %d", tc.param, c.peerActiveConnectionIDLimit(), err, tc.limit)
		}

		cfg, _ := featureConfigs(t)
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		initial := []byte("peer CID")
		client.setInitialPeerCID(initial)
		p = append([]byte{0, byte(client.originalLen)}, client.initialDestination()...)
		p = append(p, 15, byte(len(initial)))
		p = append(p, initial...)
		p = append(p, tc.param...)
		if err := client.peerParameters(p); err != nil {
			t.Fatal(err)
		}
		if got, want := client.clientCIDs.next, min(tc.limit, maxClientCIDs); got != want {
			t.Errorf("peer limit %d: client issued %d CIDs, want %d", tc.limit, got, want)
		}
	}
}

func TestPeerCIDHandshakeLimitError(t *testing.T) {
	clientConfig, serverConfig := featureConfigs(t)
	client, err := NewClient(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	p := &corePair{t: t, client: client}
	p.prepare()
	n := client.Send(0, p.packets[:])
	if n == 0 {
		t.Fatal("missing client Initial")
	}
	p.server, err = NewServer(serverConfig, p.packets[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.server.Close() })
	params := p.server.parameters()
	r := reader{b: params}
	for len(r.b) != 0 && !r.bad {
		id := r.v()
		value := r.take(r.v())
		if id == 14 {
			value[0] = 1
			break
		}
	}
	p.server.tls.SetTransportParameters(params)
	p.receiveServer(n)
	p.prepare()
	n = p.server.Send(0, p.packets[:])
	if err := client.Receive(0, p.packets[:n]); err != errTransportParameter {
		t.Fatalf("client handshake error = %v, want TRANSPORT_PARAMETER_ERROR", err)
	}
	p.sendClient()
	var close *PeerClose
	if !errors.As(p.server.Err(), &close) || close.Application || close.Code != 8 {
		t.Fatalf("peer close = %#v, want transport code 0x8", close)
	}
}

func TestPeerCIDRotationAllocs(t *testing.T) {
	c := newCorePair(t, false, DatagramSize, DatagramSize).client
	s := &c.spaces[2]
	var sequence uint64
	var wire [DatagramSize]byte
	if allocs := testing.AllocsPerRun(100, func() {
		var frame [64]byte
		for i := uint64(1); i <= 2; i++ {
			next := sequence + i
			var id [8]byte
			var token [16]byte
			binary.BigEndian.PutUint64(id[:], next)
			binary.BigEndian.PutUint64(token[:], next)
			floor := uint64(0)
			if i == 2 {
				floor = next // Retire both active CIDs before adding the new one.
			}
			data := appendCIDTestFrame(frame[:0], next, floor, id[:], token)
			if _, err := c.frames(2, data); err != nil {
				t.Fatal(err)
			}
		}
		var retired [2]bool
		for range retired {
			pn := s.next
			if c.sendPacket(2, wire[:0], false, nil, false, 0) == 0 {
				t.Fatal("missing retirement")
			}
			body := s.sent[s.active-1].body
			if body.kind != 0x19 || body.offset < sequence || body.offset > sequence+1 {
				t.Fatalf("unexpected retirement segment %+v", body)
			}
			retired[body.offset-sequence] = true
			var ack [11]byte
			r := reader{b: append(varint(ack[:0], pn), 0, 0, 0)}
			if err := c.acknowledge(2, &r, false); err != nil {
				t.Fatal(err)
			}
		}
		if retired != [2]bool{true, true} || c.Pending() {
			t.Fatal("rotation did not retire the entire previous set")
		}
		sequence += 2
	}); allocs != 0 {
		t.Fatalf("CID rotation allocated %g times per run", allocs)
	}
}

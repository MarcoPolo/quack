package h3

import (
	"bytes"
	"testing"
	"testing/fstest"

	"quack.marcopolo.io/quic"
)

func TestDatagramSettings(t *testing.T) {
	for _, tc := range []struct {
		value     uint64
		transport uint64
		want      error
	}{
		{0, 0, nil},
		{1, 65535, nil},
		{1, 0, settingsError},
		{2, 65535, settingsError},
		{64, 65535, settingsError},
	} {
		client, server, exchange := newSessionPair(t, 65535, tc.transport)
		for range 100 {
			if server.Ready() {
				break
			}
			exchange()
		}
		id, err := server.OpenUniStream()
		if err != nil {
			t.Fatal(err)
		}
		b := appendFrame([]byte{controlStream}, settingsFrame, appendVarint([]byte{0x33}, tc.value))
		if _, err := server.Write(id, b, false); err != nil {
			t.Fatal(err)
		}
		var cl Client
		for range 100 {
			exchange()
			err = cl.Step(client)
			if err != nil || cl.session.settings {
				break
			}
		}
		if err != tc.want || err == nil && (!cl.session.settings || cl.session.peerDatagrams != (tc.value == 1)) {
			t.Fatalf("SETTINGS_H3_DATAGRAM=%d, TP=%d: %v, want %v", tc.value, tc.transport, err, tc.want)
		}
	}
}

func TestQuarterStreamID(t *testing.T) {
	for _, id := range []uint64{0, 4, 4 * 64, 4 * maxQuarterStreamID} {
		wire := append(appendVarint(nil, id/4), 'x')
		got, payload, err := decodeDatagram(wire)
		if err != nil || got != id || string(payload) != "x" {
			t.Fatalf("decode %x: id=%d, payload=%q, err=%v", wire, got, payload, err)
		}
	}
	for _, wire := range [][]byte{nil, {0x40}, appendVarint(nil, maxQuarterStreamID+1)} {
		if _, _, err := decodeDatagram(wire); err != datagramError || ErrorCode(err) != 0x33 {
			t.Fatalf("invalid quarter stream ID %x: %v", wire, err)
		}
	}
}

func newDatagramSession(t *testing.T) (client, server *quic.Conn, cl *Client, r *Responder, step func()) {
	t.Helper()
	client, server, exchange := newSessionPair(t, 65535, 65535)
	cl = &Client{Authority: "localhost"}
	r = &Responder{Files: fstest.MapFS{"file": {Data: []byte("file contents")}}}
	t.Cleanup(r.Close)
	step = func() {
		t.Helper()
		exchange()
		if err := cl.Step(client); err != nil {
			t.Fatal(err)
		}
		if err := r.Step(server); err != nil {
			t.Fatal(err)
		}
	}
	if err := cl.WriteDatagram(client, 0, nil); err != ErrDatagramsUnavailable {
		t.Fatalf("write before SETTINGS: %v", err)
	}
	for range 100 {
		step()
		if cl.session.datagramsReady(client) && r.session.datagramsReady(server) {
			return
		}
	}
	t.Fatal("datagram negotiation did not finish")
	return
}

func TestHTTPDatagramExchange(t *testing.T) {
	client, server, cl, r, step := newDatagramSession(t)
	get, err := cl.Request(client, "/file")
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.WriteDatagram(client, get, nil); err != quic.ErrStream {
		t.Fatalf("GET write: %v", err)
	}
	id, err := cl.RequestDatagrams(client, "/messages")
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("expected nonzero stream ID")
	}
	if err := cl.WriteDatagram(client, id, []byte("client message")); err != nil {
		t.Fatal(err)
	}
	poll := func(read func() (uint64, []byte, bool), want string) {
		t.Helper()
		for range 100 {
			step()
			if gotID, p, ok := read(); ok {
				if gotID != id || string(p) != want {
					t.Fatalf("got datagram (%d, %q), want (%d, %q)", gotID, p, id, want)
				}
				return
			}
		}
		t.Fatal("no HTTP Datagram received")
	}
	poll(r.ReadDatagram, "client message")
	if err := r.WriteDatagram(server, id, nil); err != nil {
		t.Fatal(err)
	}
	poll(cl.ReadDatagram, "")

	if err := cl.WriteDatagram(client, id, []byte("queued before FIN")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(id, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := cl.WriteDatagram(client, id, nil); err != quic.ErrStream {
		t.Fatalf("post-FIN write: %v", err)
	}
	for range 20 {
		step()
	}
	if _, _, ok := r.ReadDatagram(); ok {
		t.Fatal("received datagram after unpacketized send side closed")
	}
	if err := r.WriteDatagram(server, id, nil); err != quic.ErrStream {
		t.Fatalf("response write after FIN: %v", err)
	}
}

func TestHTTPDatagramAbortsGET(t *testing.T) {
	client, server, cl, r, step := newDatagramSession(t)
	// Keep the plain GET receive side open. A datagram after its FIN would
	// instead be dropped, even though GET has no datagram semantics.
	id, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	headers := encodeFields(nil, field{":method", "GET"}, field{":scheme", "https"}, field{":authority", cl.Authority}, field{":path", "/file"})
	if _, err := client.Write(id, appendFrame(nil, headersFrame, headers), false); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteDatagram(appendVarint(nil, id/4)); err != nil {
		t.Fatal(err)
	}
	aborted := false
	for range 100 {
		step()
		if code, reset, _ := client.StreamReset(id); reset {
			if code != 0x33 {
				t.Fatalf("stream reset code %#x", code)
			}
			aborted = true
			break
		}
	}
	if !aborted {
		t.Fatal("GET stream was not reset")
	}
	for range 20 {
		step()
	}
	if client.StreamOpen(id) || server.StreamOpen(id) {
		t.Fatal("aborted request did not retire")
	}
	next, err := cl.Request(client, "/file")
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	var body bytes.Buffer
	var buf [128]byte
	for range 100 {
		step()
		fin, err := resp.Read(client, next, buf[:], &body)
		if err != nil {
			t.Fatal(err)
		}
		if fin {
			if resp.Status() != 200 || body.String() != "file contents" || r.Served() != 1 {
				t.Fatalf("next GET: status %d, body %q, requests served %d", resp.Status(), body.String(), r.Served())
			}
			return
		}
	}
	t.Fatal("next GET did not complete")
}

func TestMalformedHTTPDatagram(t *testing.T) {
	for _, wire := range [][]byte{nil, {0x40}, appendVarint(nil, maxQuarterStreamID+1)} {
		client, server, exchange := newSessionPair(t, 65535, 65535)
		cl, r := Client{}, Responder{}
		for range 100 {
			exchange()
			if err := cl.Step(client); err != nil {
				t.Fatal(err)
			}
			if err := r.Step(server); err != nil {
				t.Fatal(err)
			}
			if cl.session.datagramsReady(client) && r.session.datagramsReady(server) {
				break
			}
		}
		if err := server.WriteDatagram(wire); err != nil {
			t.Fatal(err)
		}
		var err error
		for range 100 {
			exchange()
			if err = cl.Step(client); err != nil {
				break
			}
		}
		if err != datagramError || ErrorCode(err) != 0x33 {
			t.Fatalf("malformed HTTP Datagram %x: %v", wire, err)
		}
	}
}

func TestServerDatagramSettingsDirection(t *testing.T) {
	for _, tc := range []struct {
		name               string
		clientTP, serverTP uint64
		id, value          uint64
		want               error
	}{
		{"server alone advertises", 0, 65535, settingsH3Datagram, 0, nil},
		{"client alone advertises", 65535, 0, settingsH3Datagram, 1, nil},
		{"client missing parameter", 0, 65535, settingsH3Datagram, 1, settingsError},
		{"legacy client setting", 0, 65535, 0xffd277, 1, nil},
		{"client extended CONNECT", 0, 65535, 0x08, 1, nil},
		{"unknown client setting", 0, 65535, 0x1fa, 42, nil},
		{"GREASE client setting", 0, 65535, 0x1f*9 + 0x21, 42, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, exchange := newSessionPair(t, tc.clientTP, tc.serverTP)
			for range 100 {
				if server.Ready() {
					break
				}
				exchange()
			}
			id, err := client.OpenUniStream()
			if err != nil {
				t.Fatal(err)
			}
			b := appendFrame([]byte{controlStream}, settingsFrame, appendVarint(appendVarint(nil, tc.id), tc.value))
			if _, err := client.Write(id, b, false); err != nil {
				t.Fatal(err)
			}
			var r Responder
			defer r.Close()
			for range 100 {
				exchange()
				err = r.Step(server)
				if err != nil || r.session.settings {
					break
				}
			}
			if err != tc.want || !r.session.settings {
				t.Fatalf("server settings=%t, err=%v, want %v", r.session.settings, err, tc.want)
			}
			if datagrams := tc.id == settingsH3Datagram && tc.value == 1; r.session.peerDatagrams != datagrams {
				t.Fatalf("peerDatagrams=%t, want %t", r.session.peerDatagrams, datagrams)
			}
		})
	}
}

func TestHTTPDatagramAlloc(t *testing.T) {
	client, server, cl, r, step := newDatagramSession(t)
	id, err := cl.RequestDatagrams(client, "/messages")
	if err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	payload := []byte("message")
	exchange := func(write func(*quic.Conn, uint64, []byte) error, c *quic.Conn, read func([]byte) (uint64, int, bool)) {
		t.Helper()
		if err := write(c, id, payload); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			step()
			gotID, n, ok := read(nil)
			if !ok && n == 0 {
				continue
			}
			if gotID != id || n != len(payload) || ok {
				t.Fatalf("short read = (%d, %d, %t), want (%d, %d, false)", gotID, n, ok, id, len(payload))
			}
			gotID, n, ok = read(buf[:])
			if gotID != id || !ok || !bytes.Equal(buf[:n], payload) {
				t.Fatalf("datagram = (%d, %q, %t)", gotID, buf[:n], ok)
			}
			return
		}
		t.Fatal("no HTTP Datagram received")
	}
	roundTrip := func() {
		exchange(cl.WriteDatagram, client, r.ReadDatagramInto)
		exchange(r.WriteDatagram, server, cl.ReadDatagramInto)
	}
	// Complete request setup and cycle through the transport's reusable slots.
	for range 2 * maxQueuedDatagrams {
		roundTrip()
	}
	if allocs := testing.AllocsPerRun(100, roundTrip); allocs != 0 {
		t.Fatalf("allocations per round trip = %g, want 0", allocs)
	}
}

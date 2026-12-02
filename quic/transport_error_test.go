package quic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func TestFrameTransportErrors(t *testing.T) {
	streamAt := func(offset uint64) []byte {
		return append(varint([]byte{0x0e, 0}, offset), 1, 'x')
	}
	cryptoAt := func(offset uint64, data ...byte) []byte {
		return append(varint(varint([]byte{6}, offset), uint64(len(data))), data...)
	}
	for _, tc := range []struct {
		name       string
		fromServer bool
		setup      func(*Conn)
		prefix     []byte
		frame      []byte
		frameType  uint64
		code       uint64
	}{
		{name: "connection flow control", setup: func(c *Conn) { c.maxDataSent = 1 }, frame: streamAt(1), frameType: 0x0e, code: 3},
		{name: "stream flow control on open", frame: streamAt(streamLimit), frameType: 0x0e, code: 3},
		{name: "stream flow control after open", prefix: streamAt(0), frame: streamAt(streamLimit), frameType: 0x0e, code: 3},
		{name: "peer exceeds bidi credit", frame: []byte{0x0a, 4 * MaxConcurrentStreams, 0}, frameType: 0x0a, code: 4},
		{name: "peer exceeds uni credit", frame: []byte{0x0a, 4*uniStreamSlots + 2, 0}, frameType: 0x0a, code: 4},
		{name: "unopened local stream", fromServer: true, frame: streamAt(0), frameType: 0x0e, code: 5},
		{name: "send-only stream", fromServer: true, frame: []byte{0x0a, 4*uniStreamSlots + 2, 0}, frameType: 0x0a, code: 5},
		{name: "stop unopened local stream", frame: []byte{5, 1, 0}, frameType: 5, code: 5},
		{name: "MAX_STREAM_DATA on unopened client stream", fromServer: true, frame: []byte{0x11, 0, 1}, frameType: 0x11, code: 5},
		{name: "MAX_STREAM_DATA on unopened server stream", frame: []byte{0x11, 1, 1}, frameType: 0x11, code: 5},
		{name: "truncated MAX_STREAM_DATA", fromServer: true, frame: []byte{0x11, 0}, frameType: 0x11, code: 7},
		{name: "stream grows final size", prefix: []byte{0x0b, 0, 0}, frame: streamAt(0), frameType: 0x0e, code: 6},
		{name: "stream offset overflow", frame: streamAt(maxOffset), frameType: 0x0e, code: 7},
		{name: "truncated stream", frame: []byte{0x0a, 0, 1}, frameType: 0x0a, code: 7},
		{name: "empty packet", code: 0x0a},
		{name: "unknown frame", frame: varint(nil, 0x40), frameType: 0x40, code: 7},
		{name: "truncated frame type", frame: []byte{0x40}, code: 7},
		{name: "negative first ACK range", frame: []byte{2, 0, 0, 0, 1}, frameType: 2, code: 7},
		{name: "negative ACK range after gap", frame: []byte{2, 0, 0, 1, 0, 0, 0}, frameType: 2, code: 7},
		{name: "ACK of unsent packet", frame: append(varint([]byte{2}, maxOffset), 0, 0, 0), frameType: 2, code: 0x0a},
		{name: "truncated CRYPTO", frame: []byte{6, 0, 1}, frameType: 6, code: 7},
		{name: "empty NEW_TOKEN", fromServer: true, prefix: []byte{7, 1, 0xff}, frame: []byte{7, 0}, frameType: 7, code: 7},
		{name: "CRYPTO offset overflow", frame: cryptoAt(maxOffset, 'x'), frameType: 6, code: 7},
		{name: "CRYPTO buffer limit", frame: cryptoAt(cryptoLimit, 'x'), frameType: 6, code: 0x0d},
		{name: "MAX_STREAMS bidi overflow", frame: varint([]byte{0x12}, maxStreamCount+1), frameType: 0x12, code: 7},
		{name: "MAX_STREAMS uni overflow", frame: varint([]byte{0x13}, maxStreamCount+1), frameType: 0x13, code: 7},
		{name: "STREAMS_BLOCKED bidi overflow", frame: varint([]byte{0x16}, maxStreamCount+1), frameType: 0x16, code: 7},
		{name: "STREAMS_BLOCKED uni overflow", frame: varint([]byte{0x17}, maxStreamCount+1), frameType: 0x17, code: 7},
		{name: "empty NEW_CONNECTION_ID", frame: newCIDTestFrame(1, 0, nil, [16]byte{}), frameType: 0x18, code: 7},
		{name: "long NEW_CONNECTION_ID", frame: newCIDTestFrame(1, 0, make([]byte, 21), [16]byte{}), frameType: 0x18, code: 7},
		{name: "no local stream slot", setup: func(c *Conn) { c.streams = nil }, frame: streamAt(0), frameType: 0x0e, code: 1},
		{name: "TLS KeyUpdate", prefix: cryptoAt(0, 24, 0), frame: cryptoAt(2, 0, 1, 0), frameType: 6, code: 0x10a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			from, to := p.client, p.server
			if tc.fromServer {
				from, to = to, from
			}
			if tc.setup != nil {
				tc.setup(to)
			}
			if tc.prefix != nil {
				if err := receiveStreamControl(p.now, from, to, tc.prefix); err != nil {
					t.Fatal(err)
				}
			}
			err := receiveStreamControl(p.now, from, to, tc.frame)
			assertLocalTransportError(t, to, err, tc.code)
			r := reader{b: to.appendClose(2, nil)}
			if typ, code, frame := r.v(), r.v(), r.v(); r.bad || typ != 0x1c || code != tc.code || frame != tc.frameType {
				t.Fatalf("encoded close = (%#x, %#x, %#x), want (0x1c, %#x, %#x)", typ, code, frame, tc.code, tc.frameType)
			}
			deliverTransportClose(p, from, to, tc.code)
		})
	}
}

func TestMaxStreamDataOnCreatedLocalStream(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	id := openResetTestStream(t, p.client)
	s := p.client.streamFor(id)
	limit := s.peerLimit + 1
	frame := streamControlFrame(0x11, id, limit)
	if err := receiveStreamControl(p.now, p.server, p.client, frame); err != nil || s.peerLimit != limit {
		t.Fatalf("opened stream limit = %d, error = %v, want %d", s.peerLimit, err, limit)
	}
	s.finRead, s.finAcked = true, true
	p.client.retireStream(s)
	if p.client.StreamOpen(id) {
		t.Fatal("stream was not retired")
	}
	if err := receiveStreamControl(p.now, p.server, p.client, frame); err != nil || p.client.StreamOpen(id) {
		t.Fatalf("MAX_STREAM_DATA on a retired stream returned %v, open = %t", err, p.client.StreamOpen(id))
	}
}

func TestPrematureQUICKeyUpdateError(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	p.client.confirmed = false
	if err := p.server.spaces[2].advanceWriteKeys(); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 0, DatagramSize)
	n := p.server.sendPacket(2, wire, false, []byte{1}, false, 0)
	if n == 0 {
		t.Fatal("failed to send new-phase packet")
	}
	err := p.client.Receive(p.now, []Datagram{{Data: wire[:n]}})
	assertLocalTransportError(t, p.client, err, 0x0e)
	deliverTransportClose(p, p.server, p.client, 0x0e)
}

func TestHandshakeTransportErrors(t *testing.T) {
	const (
		alpnExtension      = 16
		transportExtension = 57
	)
	tp := func(id, value uint64) []byte {
		b := varint(nil, value)
		return append(varint(varint(nil, id), uint64(len(b))), b...)
	}
	clientParam := func(id, value uint64) func(*Conn, []byte) []byte {
		return func(c *Conn, _ []byte) []byte {
			return append(append([]byte{15, byte(c.localLen)}, c.LocalID()...), tp(id, value)...)
		}
	}
	for _, tc := range []struct {
		name            string
		receivingClient bool
		configure       func(client, server *tls.Config)
		serverParams    func(*Conn) []byte
		extension       uint16
		edit            func(*Conn, []byte) []byte
		code            uint64
	}{
		{name: "server initial source CID missing", receivingClient: true, serverParams: func(c *Conn) []byte {
			return append([]byte{0, byte(c.originalLen)}, c.initialDestination()...)
		}, code: 8},
		{name: "server original destination CID missing", receivingClient: true, serverParams: func(c *Conn) []byte {
			return append([]byte{15, byte(c.localLen)}, c.LocalID()...)
		}, code: 8},
		{name: "short server stateless_reset_token", receivingClient: true, serverParams: func(c *Conn) []byte {
			return append(append(withoutTransportParameter(c.parameters(), 2), 2, 15), make([]byte, 15)...)
		}, code: 8},
		{name: "long server stateless_reset_token", receivingClient: true, serverParams: func(c *Conn) []byte {
			return append(append(withoutTransportParameter(c.parameters(), 2), 2, 17), make([]byte, 17)...)
		}, code: 8},
		{name: "client initial source CID missing", extension: transportExtension, edit: func(_ *Conn, _ []byte) []byte { return []byte{} }, code: 8},
		{name: "malformed parameter", extension: transportExtension, edit: func(_ *Conn, p []byte) []byte { return append(p, 0x40) }, code: 8},
		{name: "duplicate parameter", extension: transportExtension, edit: func(_ *Conn, p []byte) []byte { return append(p, tp(3, 1200)...) }, code: 8},
		{name: "invalid max UDP payload", extension: transportExtension, edit: clientParam(3, 1199), code: 8},
		{name: "initial_max_streams_bidi overflow", extension: transportExtension, edit: clientParam(8, maxStreamCount+1), code: 8},
		{name: "initial_max_streams_uni overflow", extension: transportExtension, edit: clientParam(9, maxStreamCount+1), code: 8},
		{name: "ack_delay_exponent overflow", extension: transportExtension, edit: clientParam(10, 21), code: 8},
		{name: "max_ack_delay overflow", extension: transportExtension, edit: clientParam(11, 1<<14), code: 8},
		{name: "active_connection_id_limit below minimum", extension: transportExtension, edit: clientParam(14, 1), code: 8},
		{name: "client stateless_reset_token", extension: transportExtension, edit: func(_ *Conn, p []byte) []byte {
			return append(append(p, 2, 16), make([]byte, 16)...)
		}, code: 8},
		{name: "client preferred_address", extension: transportExtension, edit: func(_ *Conn, p []byte) []byte {
			return append(append(p, 13, 42), make([]byte, 42)...)
		}, code: 8},
		{name: "server ALPN mismatch", configure: func(client, _ *tls.Config) { client.NextProtos = []string{"other"} }, code: 0x178},
		{name: "client ALPN mismatch", receivingClient: true, extension: alpnExtension, edit: func(_ *Conn, _ []byte) []byte {
			return []byte{0, 6, 5, 'o', 't', 'h', 'e', 'r'}
		}, code: 0x178},
		{name: "client omitted ALPN", configure: func(client, _ *tls.Config) { client.NextProtos = nil }, code: 0x178},
		{name: "server omitted ALPN", receivingClient: true, configure: func(_, server *tls.Config) { server.NextProtos = nil }, code: 0x178},
		{name: "ALPN unconfigured", receivingClient: true, configure: func(client, server *tls.Config) {
			client.NextProtos, server.NextProtos = nil, nil
		}, code: 0x178},
		{name: "bad certificate", receivingClient: true, configure: func(client, _ *tls.Config) { client.ServerName = "wrong.example" }, code: 0x12a},
		{name: "missing client transport extension", extension: transportExtension, edit: func(*Conn, []byte) []byte { return nil }, code: 0x16d},
		{name: "missing server transport extension", receivingClient: true, extension: transportExtension, edit: func(*Conn, []byte) []byte { return nil }, code: 0x16d},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientCfg, serverCfg := featureConfigs(t)
			if tc.configure != nil {
				tc.configure(clientCfg.TLS, serverCfg.TLS)
			}
			if !tc.receivingClient {
				p := newFeaturePair(t, clientCfg, serverCfg)
				if tc.edit != nil {
					editHandshakeExtension(t, &p.client.spaces[0], tc.extension, func(data []byte) []byte { return tc.edit(p.client, data) })
				}
				p.sendClient()
				for p.server = range p.endpoint.Connections() {
				}
				if p.server == nil {
					t.Fatal("endpoint discarded the failed handshake")
				}
				assertLocalTransportError(t, p.server, p.server.Err(), tc.code)
				p.sendServer()
				assertPeerTransportClose(t, p.client, tc.code)
				return
			}

			p := &corePair{t: t}
			var err error
			p.client, err = NewClient(clientCfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { p.client.Close() })
			p.prepare()
			n := p.client.Send(0, p.packets[:])
			if n == 0 {
				t.Fatal("missing client Initial")
			}
			p.server, err = NewServer(serverCfg, p.packets[0].Data)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { p.server.Close() })
			if tc.serverParams != nil {
				p.server.tls.SetTransportParameters(tc.serverParams(p.server))
			}
			p.receiveServer(n)
			if tc.edit != nil {
				editHandshakeExtension(t, &p.server.spaces[1], tc.extension, func(data []byte) []byte { return tc.edit(p.server, data) })
			}
			p.prepare()
			n = p.server.Send(0, p.packets[:])
			err = p.client.Receive(0, p.packets[:n])
			assertLocalTransportError(t, p.client, err, tc.code)
			deliverTransportClose(p, p.server, p.client, tc.code)
		})
	}
}

// Rewrite an extension in the first outgoing ClientHello or EncryptedExtensions.
// The receiver rejects these messages before it needs to verify the transcript.
func editHandshakeExtension(t *testing.T, s *space, id uint16, edit func([]byte) []byte) {
	t.Helper()
	data := cryptobyte.String(s.cryptoOut[:s.cryptoWrite])
	var typ uint8
	var body, field, exts cryptobyte.String
	if !data.ReadUint8(&typ) || !data.ReadUint24LengthPrefixed(&body) {
		t.Fatal("invalid TLS handshake message")
	}
	rest := body
	if typ == 1 && (!rest.Skip(2+32) || !rest.ReadUint8LengthPrefixed(&field) ||
		!rest.ReadUint16LengthPrefixed(&field) || !rest.ReadUint8LengthPrefixed(&field)) {
		t.Fatal("invalid ClientHello")
	}
	prefix := body[:len(body)-len(rest)]
	if !rest.ReadUint16LengthPrefixed(&exts) || !rest.Empty() {
		t.Fatal("invalid TLS extension block")
	}

	var out cryptobyte.Builder
	out.AddUint8(typ)
	out.AddUint24LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddBytes(prefix)
		body.AddUint16LengthPrefixed(func(extensions *cryptobyte.Builder) {
			found := false
			for !exts.Empty() {
				var ext uint16
				if !exts.ReadUint16(&ext) || !exts.ReadUint16LengthPrefixed(&field) {
					t.Fatal("invalid TLS extension")
				}
				if ext == id {
					found = true
					field = edit(field[:len(field):len(field)])
					if field == nil {
						continue
					}
				}
				extensions.AddUint16(ext)
				extensions.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(field) })
			}
			if !found {
				t.Fatalf("missing TLS extension %d in fixture", id)
			}
		})
	})
	out.AddBytes(data)
	s.cryptoWrite = 0
	s.cryptoPending, s.cryptoUnacked = cryptoOffsets{}, cryptoOffsets{}
	s.writeCrypto(out.BytesOrPanic())
}

func assertLocalTransportError(t *testing.T, c *Conn, err error, code uint64) {
	t.Helper()
	if err == nil || c.State() != Closing {
		t.Fatalf("local error = %v, state = %v, want Closing with code %#x", err, c.State(), code)
	}
	wrapped := fmt.Errorf("receive failed: %w", err)
	if code >= 0x100 {
		var alert tls.AlertError
		if !errors.As(wrapped, &alert) || uint64(alert)+0x100 != code {
			t.Fatalf("local error = %v, want TLS alert %d", err, code-0x100)
		}
	} else if !errors.Is(wrapped, ErrProtocol) {
		t.Fatalf("local error = %v, want ErrProtocol compatibility", err)
	}
	if got := transportCode(wrapped); got != code {
		t.Fatalf("wrapped error maps to %#x, want %#x", got, code)
	}
}

func deliverTransportClose(p *corePair, peer, closing *Conn, code uint64) {
	p.t.Helper()
	p.prepare()
	n := closing.Send(p.now, p.packets[:])
	if err := peer.Receive(p.now, p.packets[:n]); err != nil {
		p.t.Fatal(err)
	}
	assertPeerTransportClose(p.t, peer, code)
}

func assertPeerTransportClose(t *testing.T, peer *Conn, code uint64) {
	t.Helper()
	var close *PeerClose
	if !errors.As(peer.Err(), &close) || close.Application || close.Code != code {
		t.Fatalf("peer received %#v, want transport CONNECTION_CLOSE code %#x", peer.Err(), code)
	}
}

func withoutTransportParameter(params []byte, id uint64) []byte {
	r := reader{b: params}
	var out []byte
	for len(r.b) != 0 {
		before := r.b
		kind := r.v()
		r.take(r.v())
		if kind != id {
			out = append(out, before[:len(before)-len(r.b)]...)
		}
	}
	return out
}

func TestTransportCloseFrameReporting(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	const frame = 0x06
	p.server.startClose(uint64(errTransportParameter), frame, false, "bad parameter")
	want := LocalClose{Code: uint64(errTransportParameter), Frame: frame, Reason: "bad parameter"}
	if local, ok := p.server.LocalClose(); !ok || local != want {
		t.Fatalf("local close: %+v, %t", local, ok)
	}
	p.sendServer()
	peer, ok := p.client.Err().(*PeerClose)
	if !ok || peer.Frame != frame || peer.Code != want.Code || peer.Reason != want.Reason || peer.Application {
		t.Fatalf("peer close: %+v", peer)
	}
}

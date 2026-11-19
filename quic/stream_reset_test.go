package quic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func streamControlFrame(typ byte, fields ...uint64) []byte {
	b := []byte{typ}
	for _, field := range fields {
		b = varint(b, field)
	}
	return b
}

func receiveStreamControl(now Time, from, to *Conn, frame []byte) error {
	return to.Receive(now, []Datagram{streamControlPacket(now, from, frame)})
}

func streamControlPacket(now Time, from *Conn, frame []byte) Datagram {
	s := &from.spaces[2]
	pn := s.next
	s.next++
	*s.previous(pn) = packetHistory{time: now, eliciting: true}
	b := append([]byte{0x43}, from.remote[:from.remoteLen]...)
	off := len(b)
	b = binary.BigEndian.AppendUint32(b, uint32(pn))
	b = s.tx.aead.Seal(b, s.tx.packetNonce(pn), frame, b)
	mask := s.tx.headerMask(b[off+4 : off+20])
	b[0] ^= mask[0] & 0x1f
	for i := range 4 {
		b[off+i] ^= mask[i+1]
	}
	return Datagram{Data: b}
}

func openResetTestStream(t *testing.T, c *Conn) uint64 {
	t.Helper()
	id, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func writeResetTestStream(t *testing.T, c *Conn, id uint64, data string, fin bool) {
	t.Helper()
	if _, err := c.Write(id, []byte(data), fin); err != nil {
		t.Fatal(err)
	}
}

func TestResetStreamPreservesOtherStreams(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	server.localData, server.currentConnWindow, server.maxConnWindow = 12, 12, 12
	server.maxDataSent = 12
	client.peerData = 12
	bad := openResetTestStream(t, client)
	good := openResetTestStream(t, client)
	writeResetTestStream(t, client, bad, "abc", false)
	writeResetTestStream(t, client, good, "xyz", true)
	p.exchange()
	var dst [16]byte
	if n, fin := server.Read(bad, dst[:1]); n != 1 || fin || dst[0] != 'a' {
		t.Fatalf("first read = (%d, %t, %q)", n, fin, dst[:n])
	}
	if err := receiveStreamControl(p.now, client, server, streamControlFrame(4, bad, 271, 7)); err != nil {
		t.Fatalf("RESET_STREAM closed the connection: %v", err)
	}
	if n, _ := server.Read(bad, dst[:]); n != 0 {
		t.Fatalf("reset stream delivered %q", dst[:n])
	}
	if code, got, sending := server.StreamReset(bad); !got || sending || code != 271 {
		t.Fatalf("application reset = (%d, %t, %t)", code, got, sending)
	}
	if _, got, _ := server.StreamReset(bad); got {
		t.Fatal("reset notified twice")
	}
	for _, frame := range [][]byte{
		streamControlFrame(4, bad, 272, 7),
		{0x0e, byte(bad), 6, 1, 'g'},
	} {
		if err := receiveStreamControl(p.now, client, server, frame); err != nil {
			t.Fatalf("late frame on reset stream: %v", err)
		}
	}
	if _, got, _ := server.StreamReset(bad); got {
		t.Fatal("duplicate RESET_STREAM notified the application")
	}
	if server.recvTotal != 10 || server.consumed != 7 || server.localData != 19 {
		t.Fatalf("received %d, consumed %d, MAX_DATA %d", server.recvTotal, server.consumed, server.localData)
	}
	writeResetTestStream(t, server, bad, "", true)
	if n, fin := server.Read(good, dst[:]); !fin || string(dst[:n]) != "xyz" {
		t.Fatalf("other request = (%q, %t)", dst[:n], fin)
	}
	writeResetTestStream(t, server, good, "good response", true)
	for range 4 {
		p.exchange()
	}
	if n, fin := client.Read(good, dst[:]); !fin || string(dst[:n]) != "good response" {
		t.Fatalf("other response = (%q, %t)", dst[:n], fin)
	}
	if client.State() != Active || server.State() != Active {
		t.Fatal("connection closed")
	}
	if server.StreamOpen(bad) || server.StreamOpen(good) || client.peerBidi != MaxConcurrentStreams+2 || client.peerData != 19 {
		t.Fatalf("stream slots or flow credit not returned: MAX_STREAMS %d, MAX_DATA %d", client.peerBidi, client.peerData)
	}
}

func TestStopSendingResetsStream(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	id := openResetTestStream(t, client)
	writeResetTestStream(t, client, id, "request", true)
	p.exchange()
	var req [16]byte
	if n, fin := server.Read(id, req[:]); n != 7 || !fin {
		t.Fatalf("request = (%d, %t)", n, fin)
	}
	writeResetTestStream(t, server, id, "already sent", false)
	p.now = max(p.now+100000, server.pacing.next)
	p.sendServer()
	// Leave the sent STREAM unacknowledged, with a copy in the retry queue
	// and new data buffered behind it.
	writeResetTestStream(t, server, id, "unsent", false)
	s := &server.spaces[2]
	s.queueRetry(segment{kind: 8, length: 12})
	if err := receiveStreamControl(p.now, client, server, streamControlFrame(5, id, 0x1234)); err != nil {
		t.Fatalf("STOP_SENDING closed the connection: %v", err)
	}
	if server.WriteCapacity(id) != 0 {
		t.Fatal("stopped stream still has write capacity")
	}
	if _, err := server.Write(id, nil, true); err != ErrStream {
		t.Fatalf("write on stopped stream = %v", err)
	}
	firstPN := s.next
	p.prepare()
	n := server.Send(p.now, p.packets[:])
	if n == 0 {
		t.Fatal("missing response to STOP_SENDING")
	}
	assertNoStream := func() {
		t.Helper()
		for _, pkt := range s.sent[:s.active] {
			if pkt.pn >= firstPN && pkt.body.kind == 8 {
				t.Fatal("sent STREAM after STOP_SENDING")
			}
		}
	}
	assertNoStream()
	if st := server.streamFor(id); st.sendReset != resetSent || st.firstResetPN != firstPN {
		t.Fatal("first response did not carry RESET_STREAM")
	}
	// Drop the first RESET_STREAM and acknowledge a later packet to declare
	// it lost. Duplicate STOP_SENDING must leave the original code intact.
	p.now += server.lossDelay(s) + 1
	server.keyUpdatePing = true
	p.prepare()
	if n := server.Send(p.now, p.packets[:]); n == 0 || s.next <= firstPN+1 {
		t.Fatal("missing later packet to trigger loss")
	}
	ackRecovery(t, server, 2, s.next-1)
	if s.retries != 1 || s.retry[0].kind != 4 {
		t.Fatal("lost RESET_STREAM was not queued for retransmission")
	}
	if err := receiveStreamControl(p.now, client, server, streamControlFrame(5, id, 0x3456)); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	n = server.Send(p.now, p.packets[:])
	if n == 0 {
		t.Fatal("missing RESET_STREAM retransmission")
	}
	assertNoStream()
	if err := client.Receive(p.now, p.packets[:n]); err != nil {
		t.Fatal(err)
	}
	if st := client.streamFor(id); st == nil || st.final != 12 {
		t.Fatalf("peer did not receive final size 12: stream present=%t", st != nil)
	}
	if code, got, _ := client.StreamReset(id); !got || code != 0x1234 {
		t.Fatalf("peer reset = (%#x, %t)", code, got)
	}
	// Even a late ACK of the first copy completes the reset.
	ackRecovery(t, server, 2, firstPN)
	if server.StreamOpen(id) || client.StreamOpen(id) {
		t.Fatal("reset acknowledgment did not retire the stream")
	}
	p.exchange()
	if client.peerBidi != MaxConcurrentStreams+1 {
		t.Fatal("reset acknowledgment did not return MAX_STREAMS credit")
	}
}

func TestStopSendingBeforeStreamData(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	id := openResetTestStream(t, client)
	if err := receiveStreamControl(p.now, client, server, streamControlFrame(5, id, 0)); err != nil {
		t.Fatal(err)
	}
	p.exchange()
	if code, reset, sending := client.StreamReset(id); !reset || sending || code != 0 || client.streamFor(id).final != 0 {
		t.Fatalf("Ready stream reset = (%d, %t, %t)", code, reset, sending)
	}
	if err := client.ResetStream(id, 42); err != nil {
		t.Fatal(err)
	}
	p.exchange()
	if code, reset, sending := server.StreamReset(id); !reset || !sending || code != 42 {
		t.Fatalf("reciprocal reset = (%d, %t, %t)", code, reset, sending)
	}
	p.exchange()
	if server.StreamOpen(id) || client.StreamOpen(id) || client.peerBidi != MaxConcurrentStreams+1 {
		t.Fatal("reciprocal reset did not release both stream slots and credit")
	}
}

func TestStreamResetAllocs(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	client, server := p.client, p.server
	if allocs := testing.AllocsPerRun(100, func() {
		id := openResetTestStream(t, client)
		if err := client.ResetStream(id, 21); err != nil {
			t.Fatal(err)
		}
		p.exchange()
		if code, reset, _ := server.StreamReset(id); !reset || code != 21 {
			t.Fatalf("server reset = (%d, %t)", code, reset)
		}
		if err := server.ResetStream(id, 22); err != nil {
			t.Fatal(err)
		}
		p.exchange()
		if code, reset, _ := client.StreamReset(id); !reset || code != 22 {
			t.Fatalf("client reset = (%d, %t)", code, reset)
		}
		p.exchange()
		if client.StreamOpen(id) || server.StreamOpen(id) {
			t.Fatal("stream still open")
		}
	}); allocs != 0 {
		t.Fatalf("steady-state reset cycle allocated %g times", allocs)
	}
}

func TestStreamControlTransportErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fromServer bool
		queuedBidi bool
		prefix     []byte
		limit      uint64
		frame      []byte
		code       uint64
	}{
		{name: "reset unopened local", fromServer: true, frame: []byte{4, 0, 1, 0}, code: 5},
		{name: "stop unopened local", fromServer: true, frame: []byte{5, 0, 1}, code: 5},
		{name: "stop beyond stream limit", frame: []byte{5, 4 * MaxConcurrentStreams, 1}, code: 4},
		{name: "reset beyond stream limit", frame: []byte{4, 4 * MaxConcurrentStreams, 1, 0}, code: 4},
		{name: "reset spends unsent MAX_STREAMS", queuedBidi: true, frame: []byte{4, 4 * MaxConcurrentStreams, 1, 0}, code: 4},
		{name: "reset on send-only stream", fromServer: true, frame: []byte{4, 2, 1, 0}, code: 5},
		{name: "stop on receive-only stream", frame: []byte{5, 2, 1}, code: 5},
		{name: "reset below received offset", prefix: []byte{0x0e, 0, 4, 1, 'a'}, frame: []byte{4, 0, 1, 4}, code: 6},
		{name: "reset changes FIN size", prefix: []byte{0x0f, 0, 4, 1, 'a'}, frame: []byte{4, 0, 1, 6}, code: 6},
		{name: "reset changes reset size", prefix: []byte{4, 0, 1, 5}, frame: []byte{4, 0, 1, 6}, code: 6},
		{name: "stream beyond reset size", prefix: []byte{4, 0, 1, 5}, frame: []byte{0x0e, 0, 5, 1, 'a'}, code: 6},
		{name: "FIN changes reset size", prefix: []byte{4, 0, 1, 5}, frame: []byte{0x0f, 0, 3, 1, 'a'}, code: 6},
		{name: "reset exceeds stream credit", frame: streamControlFrame(4, 0, 1, streamLimit+1), code: 3},
		{name: "reset exceeds connection credit", prefix: []byte{0x0e, 4, 4, 1, 'a'}, limit: 8, frame: []byte{4, 0, 1, 4}, code: 3},
		{name: "reset spends unsent MAX_DATA", prefix: []byte{4, 0, 1, 5}, limit: 8, frame: []byte{4, 4, 1, 4}, code: 3},
		{name: "truncated reset", frame: []byte{4, 0, 1}, code: 7},
		{name: "truncated stop", frame: []byte{5, 0}, code: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			from, to := p.client, p.server
			if tc.fromServer {
				from, to = to, from
			}
			if tc.limit != 0 {
				to.localData, to.maxDataSent = tc.limit, tc.limit
			}
			if tc.queuedBidi {
				to.localBidi++
				to.advertiseBidi = true
			}
			if err := receiveStreamControl(p.now, from, to, append(tc.prefix, tc.frame...)); err == nil {
				t.Fatal("expected a transport error")
			}
			if to.State() != Closing {
				t.Fatalf("receiver state = %v, want Closing", to.State())
			}
			p.prepare()
			n := to.Send(p.now, p.packets[:])
			if err := from.Receive(p.now, p.packets[:n]); err != nil {
				t.Fatal(err)
			}
			var close *PeerClose
			if !errors.As(from.Err(), &close) || close.Application || close.Code != tc.code {
				t.Fatalf("peer close = %#v, want transport code %#x", close, tc.code)
			}
		})
	}
}

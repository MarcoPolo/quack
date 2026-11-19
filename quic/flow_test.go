package quic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestReceiveWindowGrowth(t *testing.T) {
	var update receiveWindowUpdate
	window := uint64(32 << 10)
	for _, step := range []struct {
		now, rtt Time
		want     uint64
	}{
		{0, 10, 32 << 10},
		{19, 10, 64 << 10},
		{39, 10, 64 << 10},
		{40, 0, 64 << 10},
		{41, 10, 96 << 10},
		{42, 10, 96 << 10},
	} {
		window = update.grow(step.now, step.rtt, window, 96<<10)
		if window != step.want {
			t.Fatalf("at %d: window = %d, want %d", step.now, window, step.want)
		}
	}
}

func TestReceiveWindowGrowthAllocs(t *testing.T) {
	c := &Conn{
		streamCapacity: 4096, streamWindow: 1024, currentConnWindow: 1024,
		maxStreamWindow: 4096, maxConnWindow: 8192, srtt: 30e6,
	}
	c.streams = c.inlineStreams[:]
	s := c.initStream(0)
	var dst [2048]byte
	allocs := testing.AllocsPerRun(100, func() {
		c.now = 0
		c.localData, c.consumed, c.currentConnWindow = 1024, 0, 1024
		c.connWindowUpdate = receiveWindowUpdate{}
		s.read, s.localLimit, s.window = 0, 1024, 1024
		s.windowUpdate = receiveWindowUpdate{}
		s.recv = ranges{}
		for _, end := range []uint64{512, 1024, 2048, 4096} {
			s.recv.add(0, end)
			c.now += 30e6
			c.Read(0, dst[:])
		}
		if s.window != 4096 || c.currentConnWindow != 8192 {
			t.Fatalf("windows = %d, %d", s.window, c.currentConnWindow)
		}
	})
	if allocs != 0 {
		t.Fatalf("window growth allocated %.2f times", allocs)
	}
}

func TestReceiveWindowUpdateWithReboundStreamGap(t *testing.T) {
	const streamWindow, connWindow, packetSize = 1 << 20, 8 << 20, 1350
	client, server := featureConfigs(t)
	client.InitialMaxStreamData, client.InitialMaxData = streamWindow, connWindow
	server.MaxUDPPayloadSize = packetSize
	p := newFeaturePair(t, client, server)
	finishFeatureHandshake(p)
	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.client.Write(id, []byte("GET /large\r\n"), true); err != nil {
		t.Fatal(err)
	}
	p.exchange()

	// Match the capture's contiguous prefix and first missing frame.
	const gapStart, gapEnd = 281366, 282677
	response := bytes.Repeat([]byte("0123456789"), 1<<20)
	received := make([]byte, 0, len(response))
	var buf [64 << 10]byte
	var fin bool
	send := func(start, end int, control []byte) {
		t.Helper()
		frame := append(control, 0x0e)
		if end == len(response) {
			frame[len(frame)-1] |= 1
		}
		frame = varint(frame, id)
		frame = varint(frame, uint64(start))
		frame = varint(frame, uint64(end-start))
		frame = append(frame, response[start:end]...)
		// Generate a peer packet with both control and stream frames.
		s := &p.server.spaces[2]
		pn := s.next
		s.next++
		s.historyFloor = max(s.historyFloor, s.next-min(s.next, uint64(len(s.history))))
		var packet [packetSize]byte
		header := append(packet[:0], 0x43)
		header = append(header, p.server.remote[:p.server.remoteLen]...)
		off := len(header)
		header = binary.BigEndian.AppendUint32(header, uint32(pn))
		plaintext := packet[len(header) : packetSize-16]
		if copy(plaintext, frame) != len(frame) {
			t.Fatal("peer frames exceed the 1350-byte datagram")
		}
		key := &s.tx
		data := key.aead.Seal(header, key.packetNonce(pn), plaintext, header)
		mask := key.headerMask(data[off+4 : off+20])
		data[0] ^= mask[0] & 0x1f
		for i := range 4 {
			data[off+i] ^= mask[i+1]
		}
		p.now += 100000
		if err := p.client.Receive(p.now, []Datagram{{Data: data}}); err != nil {
			t.Fatal(err)
		}
		for !fin {
			n, done := p.client.Read(id, buf[:])
			received = append(received, buf[:n]...)
			fin = done
			if n == 0 {
				break
			}
		}
		p.sendClient()
	}

	sendRange := func(start, end int) {
		for off := start; off < end; {
			next := min(end, off+1300)
			send(off, next, nil)
			off = next
		}
	}
	sendRange(0, gapStart)
	p.peer = netip.AddrPortFrom(p.peer.Addr(), p.peer.Port()+1)
	p.client.keyUpdatePing = true
	for range 5 {
		p.exchange()
	}
	if !p.server.PathValidated() || p.server.path.peer != p.peer {
		t.Fatal("peer did not validate the new path")
	}

	dataBlocked := varint([]byte{0x14}, connWindow)
	streamBlocked := varint(varint([]byte{0x15}, id), streamWindow)
	// The sender reports blocking while it still has data in flight.
	sendRange(gapEnd, 634388)
	send(634388, 635666, append(dataBlocked, streamBlocked...))
	sendRange(635666, streamWindow)
	peerStream := p.server.streamFor(id)
	if len(received) != gapStart || peerStream.peerLimit != streamWindow+gapStart || p.server.peerData != connWindow+gapStart {
		t.Fatalf("read %d bytes, MAX_STREAM_DATA=%d and MAX_DATA=%d, want %d, %d and %d",
			len(received), max(p.server.peerStream, peerStream.peerLimit), p.server.peerData,
			gapStart, streamWindow+gapStart, connWindow+gapStart)
	}

	// The sender can now send new bytes and the delayed retransmission
	// can fill the gap without overwriting any unread stream data.
	send(streamWindow, streamWindow+1300, nil)
	send(gapStart, gapEnd, nil)
	for off := streamWindow + 1300; off < len(response); {
		limit := min(p.server.peerData, max(p.server.peerStream, peerStream.peerLimit))
		if uint64(off) >= limit {
			t.Fatalf("peer blocked at %d (stream limit %d, connection limit %d)", off, peerStream.peerLimit, p.server.peerData)
		}
		next := min(int(limit), len(response), off+1300)
		send(off, next, nil)
		off = next
	}
	if p.server.peerData <= connWindow || !fin || !bytes.Equal(received, response) {
		t.Fatalf("received %d of %d bytes, FIN=%t, MAX_DATA=%d", len(received), len(response), fin, p.server.peerData)
	}
}

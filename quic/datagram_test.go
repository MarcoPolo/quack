package quic

import (
	"bytes"
	"testing"
)

func TestDatagramTransportParameter(t *testing.T) {
	c := Conn{server: true}
	for _, tc := range []struct {
		wire []byte
		want uint64
		err  error
	}{
		{nil, 0, nil},
		{[]byte{0x20, 1, 0}, 0, nil},
		{[]byte{0x20, 4, 0x80, 0, 0xff, 0xff}, 65535, nil},
		{[]byte{0x20, 0}, 0, errTransportParameter},
		{[]byte{0x20, 1, 0x40}, 0, errTransportParameter},
		{[]byte{0x20, 2, 1, 1}, 0, errTransportParameter},
		{[]byte{0x20, 1, 1, 0x20, 1, 1}, 0, errTransportParameter},
	} {
		err := c.peerParameters(append([]byte{15, 0}, tc.wire...))
		if err != tc.err || err == nil && c.PeerMaxDatagramFrameSize() != tc.want {
			t.Fatalf("parameter %x: limit %d, error %v", tc.wire, c.PeerMaxDatagramFrameSize(), err)
		}
	}
}

func TestDatagramFrames(t *testing.T) {
	for _, tc := range []struct {
		wire  []byte
		want  string
		space int
		early bool
		limit uint64
		err   error
	}{
		{[]byte{0x30}, "", 2, false, 1, nil},
		{[]byte{0x30, 1, 2}, "\x01\x02", 2, false, 3, nil},
		{[]byte{0x31, 0, 1}, "", 2, false, 2, nil},
		{[]byte{0x31, 1, 'x', 1}, "x", 2, false, 3, nil},
		{[]byte{0x31, 1, 'x'}, "x", 2, true, 3, nil},
		{[]byte{0x31, 2, 'x'}, "", 2, false, 65535, errFrameEncoding},
		{[]byte{0x31, 0x40, 0}, "", 2, false, 2, ErrProtocol},
		{[]byte{0x40, 0x30}, "", 2, false, 1, ErrProtocol},
		{[]byte{0x30}, "", 0, false, 65535, ErrProtocol},
		{[]byte{0x31, 0}, "", 1, false, 65535, ErrProtocol},
		{[]byte{0x30}, "", 2, true, 0, ErrProtocol},
	} {
		c := Conn{localDatagramSize: tc.limit}
		eliciting, _, err := c.framesAt(tc.space, tc.wire, tc.early, 0)
		if err != tc.err {
			t.Fatalf("frame %x in space %d: got %v, want %v", tc.wire, tc.space, err, tc.err)
		}
		if err != nil {
			continue
		}
		if eliciting != uint64(tc.wire[0]) || !c.path.nonProbing {
			t.Fatalf("frame %x was not classified as ack-eliciting and non-probing", tc.wire)
		}
		if len(tc.want) != 0 {
			if n, ok := c.ReadDatagram(nil); n != len(tc.want) || ok {
				t.Fatalf("short buffer: got (%d, %v)", n, ok)
			}
		}
		var buf [2]byte
		n, ok := c.ReadDatagram(buf[:])
		if !ok || string(buf[:n]) != tc.want {
			t.Fatalf("frame %x: got %q, %v", tc.wire, buf[:n], ok)
		}
		if n, ok := c.ReadDatagram(buf[:]); n != 0 || ok {
			t.Fatal("read past end of queue")
		}
	}

	c := Conn{localDatagramSize: 1}
	for range datagramQueueSize + 1 {
		if _, _, err := c.framesAt(2, []byte{0x30}, true, 0); err != nil {
			t.Fatal(err)
		}
	}
	if c.datagramIn.count != datagramQueueSize {
		t.Fatalf("receive queue grew to %d", c.datagramIn.count)
	}
	if _, ok := c.ReadDatagram1RTT(nil); ok || c.datagramIn.count != 0 {
		t.Fatal("1-RTT read delivered or retained early datagrams")
	}
}

func TestDatagramProtocolViolation(t *testing.T) {
	for _, limit := range []uint64{0, 1} {
		client, server := featureConfigs(t)
		server.MaxDatagramFrameSize = limit
		p := newFeaturePair(t, client, server)
		finishFeatureHandshake(p)
		if got := p.client.PeerMaxDatagramFrameSize(); got != limit {
			t.Fatalf("peer limit = %d, want %d", got, limit)
		}
		frame := []byte{0x31, 0}
		if limit == 0 {
			frame = []byte{0x30}
		}
		err := receiveStreamControl(p.now, p.client, p.server, frame)
		assertLocalTransportError(t, p.server, err, 0x0a)
	}
}

func TestDatagramExchangeAndLoss(t *testing.T) {
	client, server := featureConfigs(t)
	client.MaxDatagramFrameSize, server.MaxDatagramFrameSize = 64, 65535
	p := newFeaturePair(t, client, server)
	if err := p.client.WriteDatagram(nil); err != ErrDatagramUnsupported {
		t.Fatalf("send before transport parameters: %v", err)
	}
	finishFeatureHandshake(p)
	if p.client.PeerMaxDatagramFrameSize() != 65535 || p.server.PeerMaxDatagramFrameSize() != 64 {
		t.Fatal("incorrect negotiated limits")
	}
	if err := p.server.WriteDatagram(make([]byte, 64)); err != ErrDatagramTooLarge {
		t.Fatalf("send over peer limit: %v", err)
	}
	if err := p.client.WriteDatagram(make([]byte, p.client.datagramBudget()+1)); err != ErrDatagramTooLarge {
		t.Fatalf("send over packet budget: %v", err)
	}
	payload := bytes.Repeat([]byte{9}, p.client.datagramBudget())
	if err := p.client.WriteDatagram(payload); err != nil {
		t.Fatal(err)
	}
	if err := p.server.WriteDatagram(nil); err != nil {
		t.Fatal(err)
	}
	var buf [MaxDatagramSize]byte
	for range 10 {
		p.exchange()
		if p.client.datagramIn.count == 1 && p.server.datagramIn.count == 1 {
			break
		}
	}
	if n, ok := p.server.ReadDatagram(buf[:]); !ok || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("server read %d bytes, %v", n, ok)
	}
	if n, ok := p.client.ReadDatagram(nil); n != 0 || !ok {
		t.Fatalf("client read empty datagram: %d, %v", n, ok)
	}
	for range 10 {
		p.exchange()
	}

	// Send two separate packets into the void, one with DATAGRAM and one
	// with STREAM, then deliver later packets to drive loss detection.
	s := &p.client.spaces[2]
	if err := p.client.WriteDatagram([]byte("lost datagram")); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	p.now = max(p.now+100000, p.client.pacing.next)
	pn, flight := s.next, p.client.inFlight
	if n := p.client.Send(p.now, p.packets[:1]); n != 1 {
		t.Fatalf("sent %d packets", n)
	}
	size := len(p.packets[0].Data)
	if !s.previous(pn).eliciting || p.client.inFlight != flight+size {
		t.Fatalf("DATAGRAM packet did not add %d bytes in flight", size)
	}
	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	stream := []byte("reliable stream")
	if _, err := p.client.Write(id, stream, false); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	p.now = max(p.now+100000, p.client.pacing.next)
	if n := p.client.Send(p.now, p.packets[:1]); n != 1 {
		t.Fatalf("sent %d STREAM packets", n)
	}
	for range 5 {
		if err := p.client.WriteDatagram([]byte("delivered")); err != nil {
			t.Fatal(err)
		}
	}
	for range 30 {
		p.exchange()
	}
	if s.previous(pn).status != packetLost || s.previous(pn+1).status != packetLost || p.client.inFlight != 0 {
		t.Fatalf("loss/flight state: %v, %v, %d", s.previous(pn).status, s.previous(pn+1).status, p.client.inFlight)
	}
	if n, _ := p.server.Read(id, buf[:]); !bytes.Equal(buf[:n], stream) {
		t.Fatalf("STREAM recovery: got %q", buf[:n])
	}
	for range 5 {
		if n, ok := p.server.ReadDatagram(buf[:]); !ok || string(buf[:n]) != "delivered" {
			t.Fatalf("unexpected datagram %q, %v", buf[:n], ok)
		}
	}
	if _, ok := p.server.ReadDatagram(buf[:]); ok {
		t.Fatal("unexpected retransmitted datagram")
	}
}

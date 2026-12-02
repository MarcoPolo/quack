package quic

import (
	"bytes"
	"errors"
	"testing"
)

func TestUniStreams(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	for _, sender := range []*Conn{p.client, p.server} {
		receiver := p.server
		base := uint64(2)
		if sender == p.server {
			receiver, base = p.client, 3
		}
		if sender.NegotiatedProtocol() != "hq-interop" || sender.StreamSlots() != MaxConcurrentStreams {
			t.Fatal("unexpected ALPN or bidirectional slots")
		}
		for i := range uniStreamSlots {
			id, err := sender.OpenUniStream()
			if err != nil || id != base+4*uint64(i) {
				t.Fatalf("open = %d, %v", id, err)
			}
			if _, err := sender.Write(id, []byte("hello"), true); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := sender.OpenUniStream(); !errors.Is(err, ErrStream) || !sender.advertiseUniBlocked {
			t.Fatal("missing stream blocking")
		}
		var buf [10]byte
		read := make(map[uint64]bool)
		for i := 0; i < 100 && sender.peerUni == uniStreamSlots; i++ {
			p.exchange()
			for id := range receiver.Streams() {
				if id&3 != base {
					continue
				}
				if receiver.WriteCapacity(id) != 0 || receiver.ResetStream(id, 0) == nil {
					t.Fatal("peer uni stream is writable")
				}
				n, fin := receiver.Read(id, buf[:])
				if !fin || !bytes.Equal(buf[:n], []byte("hello")) {
					t.Fatalf("stream %d: %q, FIN %v", id, buf[:n], fin)
				}
				read[id] = true
			}
		}
		if len(read) != uniStreamSlots || sender.peerUni != 2*uniStreamSlots {
			t.Fatalf("received %d streams, credit %d", len(read), sender.peerUni)
		}
		for i := 0; i < 10 && sender.Pending(); i++ {
			p.exchange()
		}
		if id, err := sender.OpenUniStream(); err != nil || id != base+4*uniStreamSlots {
			t.Fatalf("reopen = %d, %v", id, err)
		}
	}
}

func TestUniStreamFrameDirections(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	id, err := p.server.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.server.streamForFrame(id, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.server.streamForFrame(id, 0, false); !errors.Is(err, errStreamState) {
		t.Fatalf("RESET_STREAM from receiver: %v", err)
	}
	if _, err := p.client.streamForFrame(id, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.client.streamForFrame(id, 0, true); !errors.Is(err, errStreamState) {
		t.Fatalf("STOP_SENDING from sender: %v", err)
	}
}

func TestStreamWritePendingIncludesFIN(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	id := openResetTestStream(t, p.client)
	writeResetTestStream(t, p.client, id, "request", false)
	p.exchange()
	if p.client.StreamWritePending(id) {
		t.Fatal("acknowledged bytes are still pending")
	}
	if _, err := p.client.Write(id, nil, true); err != nil {
		t.Fatal(err)
	}
	if !p.client.StreamWritePending(id) {
		t.Fatal("unacknowledged FIN is missing from pending writes")
	}
	p.exchange()
	if p.client.StreamWritePending(id) {
		t.Fatal("acknowledged FIN is still pending")
	}
}

package quic

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func protectTestPacket(key *packetKey, header, data []byte, pn uint64) []byte {
	off := len(header)
	b := binary.BigEndian.AppendUint32(header, uint32(pn))
	b = key.aead.Seal(b, key.packetNonce(pn), data, b)
	mask := key.headerMask(b[off+4 : off+20])
	firstMask := byte(0x1f)
	if b[0]&0x80 != 0 {
		firstMask = 0x0f
	}
	b[0] ^= mask[0] & firstMask
	for i := range 4 {
		b[off+i] ^= mask[i+1]
	}
	return b
}

func initialTestPacket(c *Conn, first byte, pn uint64, token, frames []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{first}, c.Version())
	b = append(append(b, byte(c.localLen)), c.LocalID()...)
	src := c.initialDestination()
	b = append(append(b, byte(len(src))), src...)
	b = append(varint(b, uint64(len(token))), token...)
	b = varint(b, uint64(4+len(frames)+16))
	return protectTestPacket(&c.spaces[0].rx, b, frames, pn)
}

func TestDiscardClearedFixedBit(t *testing.T) {
	t.Run("long header", func(t *testing.T) {
		client, server := featureConfigs(t)
		p := newFeaturePair(t, client, server)
		c := p.client
		first := longFirst(0, 3, c.Version())
		bad := initialTestPacket(c, first&^0x40, 0, nil, []byte{1})
		good := initialTestPacket(c, first, 1, nil, []byte{1})
		if err := c.Receive(p.now, []Datagram{{Data: append(bad, good...)}}); err != nil {
			t.Fatal(err)
		}
		if s := &c.spaces[0]; s.recv.contains(0) || !s.recv.contains(1) || c.State() != Active {
			t.Fatalf("Initial receive ranges = %+v, state = %v, want only packet 1 on an active connection", s.recv.a[:s.recv.n], c.State())
		}
	})
	t.Run("short header", func(t *testing.T) {
		p := newCorePair(t, false, DatagramSize, DatagramSize)
		pn := p.server.spaces[2].next
		b := protectTestPacket(&p.server.spaces[2].tx, append([]byte{3}, p.client.LocalID()...), []byte{1}, pn)
		if err := p.client.Receive(p.now, []Datagram{{Data: b}}); err != nil {
			t.Fatal(err)
		}
		if p.client.spaces[2].recv.contains(pn) || p.client.State() != Active {
			t.Fatal("short-header packet with a cleared fixed bit was processed")
		}
		if err := receiveStreamControl(p.now, p.server, p.client, []byte{1}); err != nil || !p.client.spaces[2].recv.contains(pn) {
			t.Fatalf("valid short-header packet was not processed: %v", err)
		}
	})
	t.Run("endpoint requiring Retry", func(t *testing.T) {
		client, server := featureConfigs(t)
		server.RequireRetry = true
		p := newFeaturePair(t, client, server)
		p.prepare()
		if n := p.client.Send(p.now, p.packets[:1]); n != 1 {
			t.Fatalf("client sent %d packets, want an Initial", n)
		}
		p.packets[0].Data[0] &^= 0x40
		p.receiveServer(1)
		if n := p.endpoint.Send(p.now, p.addressed[:1]); n != 0 {
			t.Fatalf("endpoint sent %d packets in response to an Initial with a cleared fixed bit", n)
		}
	})
}

func TestClientDiscardsInitialWithToken(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	c := p.client
	first := longFirst(0, 3, c.Version())
	withToken := initialTestPacket(c, first, 0, []byte{0xff}, []byte{1})
	withoutToken := initialTestPacket(c, first, 1, nil, []byte{1})
	if err := c.Receive(p.now, []Datagram{{Data: append(withToken, withoutToken...)}}); err != nil {
		t.Fatal(err)
	}
	if s := &c.spaces[0]; s.recv.contains(0) || !s.recv.contains(1) || c.State() != Active {
		t.Fatalf("Initial receive ranges = %+v, state = %v, want only the packet without a token on an active connection", s.recv.a[:s.recv.n], c.State())
	}
}

func TestKeyUpdatePacketNumberOrdering(t *testing.T) {
	type packet struct {
		offset uint64
		old    bool
	}
	for _, tc := range []struct {
		name     string
		accepted []packet
		rejected packet
	}{
		{"old after new", []packet{{1, false}, {0, true}}, packet{2, true}},
		{"old after reordered new", []packet{{3, false}, {1, false}, {0, true}}, packet{2, true}},
		{"reordered new after old", []packet{{3, false}, {2, true}}, packet{1, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			from, to := p.client, p.server
			tx, rx := &from.spaces[2], &to.spaces[2]
			firstPN, oldKey, oldPhase := tx.next, tx.tx, tx.txPhase
			if err := tx.advanceWriteKeys(); err != nil {
				t.Fatal(err)
			}
			ping := func(p packet) []byte {
				key, phase := &tx.tx, tx.txPhase
				if p.old {
					key, phase = &oldKey, oldPhase
				}
				first := byte(0x43)
				if phase {
					first |= 4
				}
				pn := firstPN + p.offset
				tx.next = max(tx.next, pn+1)
				return protectTestPacket(key, append([]byte{first}, to.LocalID()...), []byte{1}, pn)
			}
			receive := func(b []byte) error { return to.Receive(p.now, []Datagram{{Data: b}}) }
			for _, pkt := range tc.accepted {
				if err := receive(ping(pkt)); err != nil || !rx.recv.contains(firstPN+pkt.offset) {
					t.Fatalf("did not accept reordered packet %+v: %v", pkt, err)
				}
			}
			if rx.rxPhase != tx.txPhase || rx.rxOld.aead == nil {
				t.Fatal("receiver did not update while retaining old keys")
			}
			violating := ping(tc.rejected)
			corrupt := bytes.Clone(violating)
			corrupt[len(corrupt)-1] ^= 1
			failures := to.authFailures
			if err := receive(corrupt); err != nil || to.authFailures != failures+1 || to.State() != Active {
				t.Fatalf("corrupt packet returned %v, failures=%d, state=%v", err, to.authFailures, to.State())
			}
			assertLocalTransportError(t, to, receive(violating), 0x0e)
			if rx.recv.contains(firstPN+tc.rejected.offset) || to.authFailures != failures+1 {
				t.Fatal("authenticated packet with inconsistent key ordering was recorded as received or as an authentication failure")
			}
			deliverTransportClose(p, from, to, 0x0e)
		})
	}
}

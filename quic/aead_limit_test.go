package quic

import (
	"bytes"
	"crypto/tls"
	"testing"
)

func TestAEADLimitTriggersKeyUpdate(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	s := &p.client.spaces[2]
	const limit = 3
	s.tx.updateAt = s.tx.sealed + limit
	s.tx.sealLimit = s.tx.updateAt + 1
	phase := s.txPhase
	id := openResetTestStream(t, p.client)
	for range limit {
		writeResetTestStream(t, p.client, id, "before ", false)
		p.prepare()
		p.now = max(p.now+100000, p.client.pacing.next)
		if n := p.client.Send(p.now, p.packets[:1]); n != 1 || s.txPhase != phase {
			t.Fatalf("send before threshold = %d packets, phase %t", n, s.txPhase)
		}
		p.receiveServer(1)
	}
	oldUses, threshold := s.tx.sealed, s.tx.updateAt
	writeResetTestStream(t, p.client, id, "after", true)
	p.exchange()
	if s.txPhase == phase || p.server.spaces[2].rxPhase == phase {
		t.Fatal("next send did not switch to the new keys on both peers")
	}
	if oldUses != threshold || s.tx.sealed == 0 || s.tx.sealed >= oldUses {
		t.Fatalf("old key sealed %d packets (threshold %d), new key sealed %d", oldUses, threshold, s.tx.sealed)
	}
	p.exchange()
	if !p.client.KeyUpdateConfirmed() {
		t.Fatal("key update was not confirmed")
	}
	var out [64]byte
	if n, fin := p.server.Read(id, out[:]); !fin || string(out[:n]) != "before before before after" {
		t.Fatalf("received %q, FIN=%t", out[:n], fin)
	}
}

func TestAEADLimitClosesWhenKeyUpdateUnavailable(t *testing.T) {
	for _, name := range []string{"unacknowledged", "next key exhausted", "hard limit"} {
		t.Run(name, func(t *testing.T) {
			p := newCorePair(t, false, DatagramSize, DatagramSize)
			c := p.client
			s := &c.spaces[2]
			const limit = 2
			if name == "unacknowledged" || name == "hard limit" {
				if ok, err := c.UpdateKeys(); err != nil || !ok {
					t.Fatalf("initial key update = %t, %v", ok, err)
				}
			} else {
				s.txNext.sealed = s.txNext.sealLimit
			}
			s.tx.updateAt = s.tx.sealed + limit
			s.tx.sealLimit = s.tx.updateAt + 1
			if name == "hard limit" {
				s.tx.sealLimit = s.tx.updateAt
			}
			phase := s.txPhase
			id := openResetTestStream(t, c)
			if _, err := c.Write(id, bytes.Repeat([]byte{'x'}, 5*DatagramSize), true); err != nil {
				t.Fatal(err)
			}
			for range limit {
				p.prepare()
				p.now = max(p.now+100000, c.pacing.next)
				if n := c.Send(p.now, p.packets[:1]); n != 1 {
					t.Fatalf("sent %d packets before limit", n)
				}
				p.receiveServer(1) // Withhold the ACKs for the current phase.
			}
			stream := c.streamFor(id)
			sent := stream.sent
			p.prepare()
			p.now = max(p.now+100000, c.pacing.next)
			n := c.Send(p.now, p.packets[:])
			assertLocalTransportError(t, c, c.Err(), 0x0f)
			if s.txPhase != phase || stream.sent != sent || s.tx.sealed != s.tx.sealLimit {
				t.Fatalf("phase=%t, stream bytes before/after=%d/%d, key uses=%d/%d", s.txPhase, sent, stream.sent, s.tx.sealed, s.tx.sealLimit)
			}
			if name == "hard limit" {
				if n != 0 || c.Pending() {
					t.Fatalf("exhausted key left %d packets and pending=%t", n, c.Pending())
				}
			} else {
				if n != 1 {
					t.Fatalf("sent %d packets, want one CONNECTION_CLOSE", n)
				}
				p.receiveServer(n)
				assertPeerTransportClose(t, p.server, 0x0f)
			}
			p.prepare()
			if n := c.Send(p.now, p.packets[:]); n != 0 {
				t.Fatalf("sent %d more packets after close", n)
			}
		})
	}
}

func TestAEADLimitCountsFailuresAcrossKeyPhases(t *testing.T) {
	p := newCorePair(t, false, DatagramSize, DatagramSize)
	p.server.integrityLimit = 3
	badPing := func() Datagram {
		t.Helper()
		p.client.keyUpdatePing = true
		p.prepare()
		p.now = max(p.now+100000, p.client.pacing.next)
		if p.client.Send(p.now, p.packets[:1]) != 1 {
			t.Fatal("missing PING")
		}
		b := bytes.Clone(p.packets[0].Data)
		b[len(b)-1] ^= 1
		return Datagram{Data: b}
	}
	old := badPing()
	if err := p.server.Receive(p.now, []Datagram{old}); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.client.UpdateKeys(); err != nil || !ok {
		t.Fatalf("key update = %t, %v", ok, err)
	}
	p.exchange()
	if !p.server.spaces[2].rxPhase || p.server.spaces[2].rxOld.aead == nil {
		t.Fatal("receiver needs both key phases")
	}
	if err := p.server.Receive(p.now, []Datagram{old}); err != nil {
		t.Fatalf("closed before reaching the integrity limit: %v", err)
	}
	current := badPing()
	err := p.server.Receive(p.now, []Datagram{current, current})
	assertLocalTransportError(t, p.server, err, 0x0f)
	if err := p.server.Receive(p.now, []Datagram{current}); err != nil || p.server.authFailures != 3 {
		t.Fatalf("receive after limit returned %v with %d failures", err, p.server.authFailures)
	}
	deliverTransportClose(p, p.client, p.server, 0x0f)
}

func TestAEADLimitClosesDuringEarlyData(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	server.EarlyDataReplayCache = new(EarlyDataReplayCache)
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	server.TLS.SetSessionTicketKeys([][32]byte{{0xfe}})
	finishFeatureHandshake(newFeaturePair(t, client, server))
	p := newFeaturePair(t, client, server)
	c := p.client
	if !c.EarlyReady() {
		t.Fatal("missing early write key")
	}
	c.early.updateAt, c.early.sealLimit = 1, 2
	id := openResetTestStream(t, c)
	if _, err := c.Write(id, bytes.Repeat([]byte{'x'}, 3*DatagramSize), true); err != nil {
		t.Fatal(err)
	}
	for {
		p.prepare()
		if n := c.Send(p.now, p.packets[:1]); n != 1 {
			t.Fatalf("sent %d packets while waiting for 0-RTT", n)
		}
		kind := packetKind(p.packets[0].Data[0], Version1)
		p.receiveServer(1)
		if kind == 1 {
			break
		}
		if kind != 0 {
			t.Fatalf("unexpected packet kind %d before 0-RTT", kind)
		}
	}
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil || !p.server.SessionInfo().EarlyData {
		t.Fatal("server did not accept early data")
	}
	stream := c.streamFor(id)
	sent := stream.sent
	p.prepare()
	n := c.Send(p.now, p.packets[:])
	assertLocalTransportError(t, c, c.Err(), 0x0f)
	if n != 1 || packetKind(p.packets[0].Data[0], Version1) != 0 || c.early.sealed != 1 || stream.sent != sent {
		t.Fatalf("after early limit sent %d packets, early key uses=%d, stream bytes before/after=%d/%d", n, c.early.sealed, sent, stream.sent)
	}
	p.receiveServer(n)
	assertPeerTransportClose(t, p.server, 0x0f)
}

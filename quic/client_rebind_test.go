package quic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDisableActiveMigrationTransportParameter(t *testing.T) {
	for _, role := range []struct {
		name   string
		server bool
	}{
		{"client", false},
		{"server", true},
	} {
		t.Run(role.name, func(t *testing.T) {
			c := Conn{server: role.server}
			r := reader{b: c.parameters()}
			var count int
			for len(r.b) > 0 && !r.bad {
				id := r.v()
				value := r.take(r.v())
				if id == 0x0c {
					count++
					if len(value) != 0 {
						t.Fatalf("disable_active_migration has length %d, want 0", len(value))
					}
				}
			}
			if r.bad {
				t.Fatal("malformed transport parameters")
			}
			want := 0
			if role.server {
				want = 1
			}
			if count != want {
				t.Fatalf("found %d disable_active_migration (0x0c) parameters, want %d", count, want)
			}
		})
	}
}

func TestClientAnswersBatchedPathChallenges(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	p.prepare()
	tokens := []uint64{0x93069a643b88c8a9, 0xf4f229e09a6982d8}
	for i, token := range tokens {
		d := &p.packets[i]
		var frame [pathFrameLen]byte
		frame[0] = pathChallengeType
		binary.BigEndian.PutUint64(frame[1:], token)
		n := p.server.sendPacket(2, d.Data[:0:p.server.pathPacketOverhead()], false, frame[:], true, 0)
		if n == 0 {
			t.Fatal("could not send challenge")
		}
		d.Data = d.Data[:n]
	}
	if err := p.client.Receive(p.now, p.packets[:len(tokens)]); err != nil {
		t.Fatal(err)
	}
	p.prepare()
	if n := p.client.Send(p.now, p.packets[:len(tokens)]); n != len(tokens) {
		t.Fatalf("client sent %d datagrams for %d queued challenges", n, len(tokens))
	}
	for i, token := range tokens {
		d := p.packets[i]
		if len(d.Data) != minInitialSize {
			t.Fatalf("response %d: got datagram size %d, want %d", i, len(d.Data), minInitialSize)
		}
		p.server.path.probing = true
		p.server.path.sentChallenges = 1
		p.server.path.challenges[0] = pathChallenge{token: token, padded: true}
		p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: d, Addr: p.peer}})
		if p.server.path.probing {
			t.Fatalf("response %d did not echo challenge %016x", i, token)
		}
	}
}

func TestClientAnswersRebindingChallengeOnSpareCID(t *testing.T) {
	for _, rebound := range []string{"127.0.0.1:23457", "127.0.0.2:23457"} {
		t.Run(rebound, func(t *testing.T) {
			client, server := featureConfigs(t)
			p := newFeaturePair(t, client, server)
			var spare []byte
			p.drop = func(fromClient bool, d Datagram) bool {
				if !fromClient || p.server == nil || d.Data[0]&0x80 != 0 {
					return false
				}
				// The simulated peer records the advertised spare CID for use
				// as the destination on its first packet to the rebound path.
				data := openShortTestPacket(t, &p.client.spaces[2].tx, p.server.localLen, d)
				if len(data) >= 28 && bytes.Equal(data[:4], []byte{0x18, 1, 0, 8}) {
					spare = bytes.Clone(data[4:12])
				}
				return false
			}
			finishFeatureHandshake(p)
			if len(spare) == 0 {
				t.Fatal("peer could not validate a rebound path without a spare client CID")
			}

			p.server.remoteLen = copy(p.server.remote[:], spare)
			p.peer = netip.MustParseAddrPort(rebound)
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			request := []byte("GET /rebind\r\n")
			if _, err := p.client.Write(id, request, true); err != nil {
				t.Fatal(err)
			}
			p.sendClient()
			if !p.server.path.probing {
				t.Fatal("peer did not start path validation")
			}
			p.exchange()
			p.exchange()
			if p.server.path.probing || !p.server.validated || p.server.path.peer != p.peer {
				t.Fatal("peer did not validate the rebound path")
			}
			response := []byte("rebound path")
			if _, err := p.server.Write(id, response, true); err != nil {
				t.Fatal(err)
			}
			p.exchange()
			var received [32]byte
			if n, fin := p.client.Read(id, received[:]); !fin || !bytes.Equal(received[:n], response) {
				t.Fatalf("client received %q, FIN=%t", received[:n], fin)
			}
		})
	}
}

func TestClientSuppliesCIDForSecondRebind(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)

	type advertisedCID struct {
		id          []byte
		retirePrior uint64
	}
	ids := map[uint64]advertisedCID{0: {id: bytes.Clone(p.client.local[:p.client.localLen])}}
	holdRetirement := true
	retirementSent := false
	p.drop = func(fromClient bool, d Datagram) bool {
		if p.server == nil || d.Data[0]&0x80 != 0 || !fromClient && !holdRetirement {
			return false
		}
		sender, receiver := p.client, p.server
		if !fromClient {
			sender, receiver = receiver, sender
		}
		r := reader{b: openShortTestPacket(t, &sender.spaces[2].tx, receiver.localLen, d)}
		typ := r.v()
		if typ == 2 || typ == 3 {
			r.v()
			r.v()
			count := r.v()
			r.v()
			for range count {
				r.v()
				r.v()
			}
			if typ == 3 {
				r.v()
				r.v()
				r.v()
			}
			typ = r.v()
		}
		if !fromClient && typ == retireConnectionIDFrame && r.v() == 0 {
			retirementSent = true
			return true
		}
		if fromClient && typ == newConnectionIDFrame {
			seq, prior := r.v(), r.v()
			id := bytes.Clone(r.take(uint64(r.take(1)[0])))
			r.take(16)
			if r.bad {
				t.Fatal("malformed NEW_CONNECTION_ID")
			}
			ids[seq] = advertisedCID{id, prior}
			active := 0
			for n := range ids {
				if n >= prior {
					active++
				}
			}
			if active > 2 {
				t.Fatalf("peer's CID limit exceeded: %d active IDs", active)
			}
		}
		return false
	}
	finishFeatureHandshake(p)

	id, err := p.client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.client.Write(id, []byte("GET /rebind\r\n"), true); err != nil {
		t.Fatal(err)
	}
	p.exchange()

	// Use the old binding for the first part of the response. The peer
	// keeps the previous path as a backup and retires CIDs only on request.
	var received []byte
	var buf [64]byte
	read := func(wantFIN bool) {
		t.Helper()
		n, fin := p.client.Read(id, buf[:])
		if fin != wantFIN {
			t.Fatalf("read %d bytes, FIN=%t, want FIN=%t", n, fin, wantFIN)
		}
		received = append(received, buf[:n]...)
	}
	write := func(data string, fin bool) {
		t.Helper()
		if _, err := p.server.Write(id, []byte(data), fin); err != nil {
			t.Fatal(err)
		}
		p.exchange()
		read(fin)
	}
	write("original ", false)

	for i, port := range []uint16{23457, 23458} {
		seq := uint64(i + 1)
		spare, ok := ids[seq]
		if !ok {
			t.Fatalf("rebind %d: peer has no unused client CID after receiving %d response bytes", seq, len(received))
		}
		if spare.retirePrior != seq-1 {
			t.Fatalf("CID %d requests retirement through %d, want %d (exclusive)", seq, spare.retirePrior, seq-1)
		}
		if spare.retirePrior != 0 {
			// The old CID still accepts packets while retirement is in flight.
			cid := ids[0].id
			p.server.remoteLen = copy(p.server.remote[:], cid)
			pn := sendServerTestFrames(p, []byte{1})
			if !p.client.spaces[2].recv.contains(pn) {
				t.Fatal("discarded an in-flight packet before its CID was retired")
			}
			if !retirementSent {
				t.Fatal("peer did not send RETIRE_CONNECTION_ID for the old CID")
			}
			// Allow recovery to deliver a fresh copy of the retirement.
			holdRetirement = false
			p.server.remoteLen = copy(p.server.remote[:], ids[1].id)
			for attempts := 0; attempts < 4 && p.client.clientCID(0) != nil; attempts++ {
				if at, _, _ := p.server.deadline(); at != Never {
					p.now = max(p.now, at)
					p.server.HandleTimeout(p.now)
				}
				p.exchange()
			}
			if p.client.clientCID(0) != nil {
				t.Fatal("peer did not recover the lost retirement")
			}
			p.server.remoteLen = copy(p.server.remote[:], cid)
			pn = sendServerTestFrames(p, []byte{1})
			if p.client.spaces[2].recv.contains(pn) {
				t.Fatal("accepted a packet after its CID was retired")
			}
		}
		p.server.peerCIDs.current = seq
		p.server.remoteLen = copy(p.server.remote[:], spare.id)
		p.peer = netip.AddrPortFrom(p.peer.Addr(), port)
		p.client.keyUpdatePing = true
		p.sendClient()
		if !p.server.path.probing {
			t.Fatalf("rebind %d: peer did not start path validation", seq)
		}
		for range 5 {
			p.exchange()
		}
		if !p.server.PathValidated() || p.server.path.peer != p.peer {
			t.Fatalf("rebind %d: peer did not validate the new path", seq)
		}
		final := i == 1
		part := "first "
		if final {
			part = "second"
		}
		write(part, final)
	}
	if want := "original first second"; string(received) != want {
		t.Fatalf("download %q, want %q", received, want)
	}
}

func openShortTestPacket(t *testing.T, key *packetKey, cidLen int, d Datagram) []byte {
	t.Helper()
	off := 1 + cidLen
	header := bytes.Clone(d.Data[:off+4])
	mask := key.headerMask(d.Data[off+4 : off+20])
	header[0] ^= mask[0] & 0x1f
	for i := range 4 {
		header[off+i] ^= mask[i+1]
	}
	pn := uint64(binary.BigEndian.Uint32(header[off:]))
	data, err := key.aead.Open(nil, key.packetNonce(pn), d.Data[off+4:], header)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sendServerTestFrames(p *corePair, frames []byte) uint64 {
	p.t.Helper()
	p.prepare()
	pn := p.server.spaces[2].next
	d := &p.packets[0]
	n := p.server.sendPacket(2, d.Data[:0:minInitialSize], false, frames, true, 0)
	if n == 0 {
		p.t.Fatal("could not send peer frames")
	}
	d.Data = d.Data[:n]
	if err := p.client.Receive(p.now, p.packets[:1]); err != nil {
		p.t.Fatal(err)
	}
	return pn
}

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
				key := &p.client.spaces[2].tx
				off := 1 + p.server.localLen
				header := bytes.Clone(d.Data[:off+4])
				mask := key.headerMask(d.Data[off+4 : off+20])
				header[0] ^= mask[0] & 0x1f
				var pn uint64
				for i := range 4 {
					header[off+i] ^= mask[i+1]
					pn = pn<<8 | uint64(header[off+i])
				}
				data, err := key.aead.Open(nil, key.packetNonce(pn), d.Data[off+4:], header)
				if err == nil && len(data) >= 28 && bytes.Equal(data[:4], []byte{0x18, 1, 0, 8}) {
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

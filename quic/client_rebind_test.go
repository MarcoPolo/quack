package quic

import (
	"bytes"
	"net/netip"
	"testing"
)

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

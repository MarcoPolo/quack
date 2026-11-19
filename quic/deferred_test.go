package quic

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"testing"
)

func TestEarlyRequestSurvivesDroppedClientFinished(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		name := "same path"
		if rebind {
			name = "rebound port"
		}
		t.Run(name, func(t *testing.T) {
			client, server := featureConfigs(t)
			p := newFeaturePair(t, client, server)
			p.sendClient()
			for p.server = range p.endpoint.Connections() {
			}
			if p.server == nil {
				t.Fatal("server did not accept the client Initial")
			}
			p.now += 5e6
			p.sendServer()
			if !p.client.Ready() || p.server.Ready() {
				t.Fatal("expected only the client to have finished TLS")
			}
			id, err := p.client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			request := []byte("GET /file\r\n")
			if _, err := p.client.Write(id, request, true); err != nil {
				t.Fatal(err)
			}

			appPeer := p.peer
			if rebind {
				appPeer = netip.AddrPortFrom(appPeer.Addr(), appPeer.Port()+1)
			}
			const dropFinished = 3
			finished, appPackets, appSize := 0, 0, 0
			wantCredit := p.server.receivedBytes
			sendClient := func() {
				p.prepare()
				n := p.client.Send(p.now, p.packets[:])
				for _, d := range p.packets[:n] {
					addr := p.peer
					if d.Data[0]&0x80 == 0 {
						appPackets++
						addr, d.ECN = appPeer, CE
						appSize = len(d.Data)
					} else if packetKind(d.Data[0], Version1) == 2 {
						finished++
						if finished <= dropFinished {
							continue
						}
						// Exercise replay of only the original buffered
						// packets by losing any coalesced 1-RTT probe.
						off, _, _, _ := longHeader(d.Data)
						r := reader{b: d.Data[off:]}
						length := r.v()
						d.Data = d.Data[:len(d.Data)-len(r.b)+int(length)]
					}
					if addr == p.peer {
						wantCredit += len(d.Data)
					}
					p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: d, Addr: addr}})
					clear(d.Data) // The receive buffers belong to the caller.
				}
			}
			p.now += 5e6
			requestAt := p.now
			sendClient()
			if appPackets != 2 {
				t.Fatalf("sent %d early application packets, want a CID and a request", appPackets)
			}
			if p.server.StreamOpen(id) || p.server.spaces[2].recv.n != 0 || p.server.receivedBytes != wantCredit {
				t.Fatal("early packets were processed or receive credit was incorrect")
			}
			for range 2 {
				p.now = p.client.NextTimeout()
				p.client.HandleTimeout(p.now)
				sendClient()
			}
			if !p.server.Ready() || finished <= dropFinished || appPackets != 2 || p.server.deferred != nil {
				t.Fatalf("ready=%t Finished attempts=%d application packets=%d buffered=%t",
					p.server.Ready(), finished, appPackets, p.server.deferred != nil)
			}
			if got := p.server.spaces[2].receivedECN[CE]; got != 2 {
				t.Fatalf("received %d CE marks, want 2", got)
			}
			if p.server.spaces[2].largestReceivedAt != requestAt {
				t.Fatal("ACK delay must include time spent waiting for the read key")
			}
			var got [64]byte
			if n, fin := p.server.Read(id, got[:]); !fin || !bytes.Equal(got[:n], request) {
				t.Fatalf("server read %q, FIN=%t", got[:n], fin)
			}
			if rebind {
				if p.endpoint.PeerAddress(p.server) != appPeer || !p.server.path.probing ||
					p.server.path.previous.addr != p.peer || p.server.receivedBytes != appSize ||
					p.server.path.source != p.peer {
					t.Fatal("replayed request did not start validation with its own datagram metadata")
				}
				return
			}
			if p.server.receivedBytes != wantCredit {
				t.Fatal("replay counted the same UDP datagram twice")
			}
			response := []byte("file contents")
			if _, err := p.server.Write(id, response, true); err != nil {
				t.Fatal(err)
			}
			p.now += 5e6
			p.sendServer()
			if n, fin := p.client.Read(id, got[:]); !fin || !bytes.Equal(got[:n], response) {
				t.Fatalf("client read %q, FIN=%t", got[:n], fin)
			}
		})
	}
}

func TestClientReplaysEarlyResponseAndHandshake(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	server.EarlyDataReplayCache = new(EarlyDataReplayCache)
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	server.TLS.SetSessionTicketKeys([][32]byte{{1}})
	finishFeatureHandshake(newFeaturePair(t, client, server))

	p := newFeaturePair(t, client, server)
	id, err := p.client.OpenStream()
	if err != nil || !p.client.EarlyReady() {
		t.Fatalf("client did not resume with 0-RTT: %v", err)
	}
	if _, err := p.client.Write(id, []byte("GET /file\r\n"), true); err != nil {
		t.Fatal(err)
	}
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	var got [64]byte
	if p.server == nil {
		t.Fatal("server did not accept the client Initial")
	}
	if n, fin := p.server.Read(id, got[:]); !fin || n == 0 {
		t.Fatal("server did not receive the 0-RTT request")
	}
	response := []byte("early response")
	if _, err := p.server.Write(id, response, true); err != nil {
		t.Fatal(err)
	}
	p.now += 5e6
	p.prepare()
	n := p.endpoint.Send(p.now, p.addressed[:])
	var initials []Datagram
	var handshake Datagram
	var apps []Datagram
	for _, d := range p.addressed[:n] {
		switch {
		case d.Data[0]&0x80 == 0:
			apps = append(apps, d.Datagram)
		case packetKind(d.Data[0], Version1) == 0:
			initials = append(initials, d.Datagram)
		case packetKind(d.Data[0], Version1) == 2:
			if len(handshake.Data) != 0 {
				t.Fatal("expected a single server Handshake packet")
			}
			handshake = d.Datagram
		}
	}
	if len(initials) == 0 || len(handshake.Data) == 0 || len(apps) != 1 {
		t.Fatalf("sent %d Initial, %d Handshake bytes and %d 1-RTT packets",
			len(initials), len(handshake.Data), len(apps))
	}
	app := apps[0]
	app.ECN = ECT0

	// The response arrives first. The next datagram coalesces Handshake
	// with a copy of the response that carries a different ECN mark.
	coalesced := Datagram{Data: append(bytes.Clone(handshake.Data), app.Data...), ECN: ECT1}
	p.server.keyUpdatePing = true
	overflowPN := p.server.spaces[2].next
	var wire [DatagramSize]byte
	size := p.server.sendPacket(2, wire[:0], false, nil, false, 0)
	if size == 0 {
		t.Fatal("missing PING to test queue overflow")
	}
	overflow := Datagram{Data: wire[:size], ECN: CE}
	if err := p.client.Receive(p.now, []Datagram{app, coalesced, handshake, overflow}); err != nil {
		t.Fatal(err)
	}
	if n, fin := p.client.Read(id, got[:]); p.client.Ready() || fin || n != 0 {
		t.Fatal("client processed the early response before handshake completion")
	}
	clear(app.Data)
	clear(coalesced.Data)
	clear(handshake.Data)
	p.now += 5e6
	if err := p.client.Receive(p.now, initials); err != nil {
		t.Fatal(err)
	}
	if n, fin := p.client.Read(id, got[:]); !p.client.Ready() || !fin || !bytes.Equal(got[:n], response) {
		t.Fatalf("ready=%t client read %q, FIN=%t", p.client.Ready(), got[:n], fin)
	}
	if p.client.deferred != nil || p.client.spaces[1].receivedECN[ECT1] != 1 || p.client.spaces[2].receivedECN[ECT0] != 1 {
		t.Fatal("replay did not preserve ECN or release the buffer")
	}
	if p.client.spaces[2].recv.contains(overflowPN) {
		t.Fatal("client replayed a packet beyond the buffer capacity")
	}
}

func TestClientReplaysHandshakeBeforeVersionSwitch(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, server.EnableVersion2 = true, true
	p := newFeaturePair(t, client, server)
	p.sendClient()
	var initials []Datagram
	p.drop = func(fromClient bool, d Datagram) bool {
		if !fromClient && d.Data[0]&0x80 != 0 && packetKind(d.Data[0], Version2) == 0 {
			d.Data = bytes.Clone(d.Data)
			initials = append(initials, d)
			return true
		}
		return false
	}
	p.now += 5e6
	p.sendServer()
	if len(initials) == 0 || p.client.Version() != Version1 || p.client.Ready() {
		t.Fatal("expected server Initials to be withheld before the version switch")
	}
	if err := p.client.Receive(p.now, initials); err != nil {
		t.Fatal(err)
	}
	if !p.client.Ready() || p.client.Version() != Version2 {
		t.Fatal("client did not replay the deferred v2 Handshake")
	}
}

package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

const unknownVersion = 0x12345678

func versionNegotiation(dst, src []byte, versions ...uint32) []byte {
	b := append([]byte{0x80, 0, 0, 0, 0, byte(len(dst))}, dst...)
	b = append(append(b, byte(len(src))), src...)
	for _, version := range versions {
		b = binary.BigEndian.AppendUint32(b, version)
	}
	return b
}

func TestVersionNegotiationLongConnectionIDs(t *testing.T) {
	client, server := featureConfigs(t)
	server.EnableVersion2 = true
	p := newFeaturePair(t, client, server)
	for _, ids := range [][2]int{{21, 8}, {8, 21}, {255, 255}} {
		dst := bytes.Repeat([]byte{0x12}, ids[0])
		src := bytes.Repeat([]byte{0x34}, ids[1])
		b := binary.BigEndian.AppendUint32([]byte{0x80}, unknownVersion)
		b = append(append(b, byte(len(dst))), dst...)
		b = append(append(b, byte(len(src))), src...)
		b = append(b, make([]byte, minInitialSize-len(b))...)
		p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: Datagram{Data: b}, Addr: p.peer}})
		p.prepare()
		want := versionNegotiation(src, dst, Version1, Version2)
		n := p.endpoint.Send(p.now, p.addressed[:1])
		d := p.addressed[0]
		if n != 1 || d.Addr != p.peer || d.Data[0]&0x80 == 0 || !bytes.Equal(d.Data[1:], want[1:]) {
			t.Errorf("CID lengths %v: sent %d packets, want VN echoing both CIDs", ids, n)
		}
		b[0] = longFirst(0, 3, Version1)
		binary.BigEndian.PutUint32(b[1:], Version1)
		if _, _, initial := p.endpoint.destination(AddressedDatagram{Datagram: Datagram{Data: b}, Addr: p.peer}); initial {
			t.Errorf("CID lengths %v: accepted oversized CIDs for v1", ids)
		}
	}
}

func TestClientVersionNegotiationAbandons(t *testing.T) {
	for _, version := range []uint32{unknownVersion, Version2} {
		client, server := featureConfigs(t)
		p := newFeaturePair(t, client, server)
		c := p.client
		p.prepare()
		if n := c.Send(p.now, p.packets[:]); n == 0 || binary.BigEndian.Uint32(p.packets[0].Data[1:5]) != Version1 {
			t.Fatal("missing v1 Initial")
		}
		pto, idle := c.NextTimeout(), c.idleAt
		p.now += 1e6
		vn := versionNegotiation(c.LocalID(), c.initialDestination(), version)
		if err := c.Receive(p.now, []Datagram{{Data: vn}}); err != errVersionNegotiation || c.Err() != err || c.State() != Closed {
			t.Errorf("version %#x at %d (idle at %d): Receive=%v, Err=%v, State=%v", version, p.now, idle, err, c.Err(), c.State())
		}
		for _, now := range []Time{p.now, pto, idle} {
			c.HandleTimeout(now)
			p.prepare()
			if n := c.Send(now, p.packets[:]); n != 0 || c.Pending() || c.NextTimeout() != Never {
				t.Errorf("version %#x at %d: sent %d datagrams, pending=%t, timeout=%d", version, now, n, c.Pending(), c.NextTimeout())
			}
		}
	}
}

func TestClientVersionNegotiationIgnores(t *testing.T) {
	for _, scenario := range []string{"current version", "malformed", "after Initial", "after Retry", "after handshake"} {
		t.Run(scenario, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.EnableVersion2 = true
			server.RequireRetry = scenario == "after Retry"
			p := newFeaturePair(t, client, server)
			c := p.client
			p.sendClient()
			vn := versionNegotiation(c.LocalID(), c.initialDestination(), unknownVersion)
			packets := [][]byte{vn}
			switch scenario {
			case "current version":
				packets[0] = versionNegotiation(c.LocalID(), c.initialDestination(), Version2, Version1)
			case "malformed":
				badSrc := bytes.Clone(c.initialDestination())
				badSrc[0] ^= 1
				badDst := bytes.Clone(c.LocalID())
				badDst[0] ^= 1
				packets = [][]byte{
					vn[:6], vn[:len(vn)-5], vn[:len(vn)-4], vn[:len(vn)-1],
					versionNegotiation(c.LocalID(), badSrc, unknownVersion),
					versionNegotiation(badDst, c.initialDestination(), unknownVersion),
				}
			case "after Initial":
				p.prepare()
				if p.endpoint.Send(p.now, p.addressed[:1]) != 1 || c.Receive(p.now, []Datagram{p.addressed[0].Datagram}) != nil || !c.gotRemote || c.Ready() {
					t.Fatal("expected a valid server Initial before handshake completion")
				}
			case "after Retry":
				p.sendServer()
				if !c.RetryReceived() {
					t.Fatal("expected a valid Retry")
				}
			case "after handshake":
				finishFeatureHandshake(p)
			}
			for _, b := range packets {
				if err := c.Receive(p.now, []Datagram{{Data: b}}); err != nil || c.Err() != nil || c.State() != Active || c.Version() != Version1 {
					t.Fatalf("acted on Version Negotiation packet %x: %v", b, err)
				}
			}
			finishFeatureHandshake(p)
		})
	}
}

func TestClientVersionNegotiationRestarts(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		from, to   uint32
		wireServer bool
	}{
		{"v1 to v2", Version1, Version2, false},
		{"v2 to v1", Version2, Version1, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.EnableVersion2 = true
			client.StartVersion2 = scenario.from == Version2
			server.EnableVersion2 = scenario.to == Version2
			p := newFeaturePair(t, client, server)
			c := p.client
			p.prepare()
			n := c.Send(p.now, p.packets[:])
			if n == 0 || binary.BigEndian.Uint32(p.packets[0].Data[1:5]) != scenario.from {
				t.Fatal("missing original Initial")
			}
			_, dst, src, _ := longHeader(p.packets[0].Data)
			oldDst, oldSrc := bytes.Clone(dst), bytes.Clone(src)
			vn := Datagram{Data: versionNegotiation(oldSrc, oldDst, scenario.to)}
			if scenario.wireServer {
				p.receiveServer(n)
				p.prepare()
				if p.endpoint.Send(p.now, p.addressed[:1]) != 1 || !bytes.Equal(p.addressed[0].Data[1:], vn.Data[1:]) {
					t.Fatal("missing VN from the v1-only endpoint")
				}
				vn = p.addressed[0].Datagram
			}
			p.now = c.NextTimeout() + 1 // Leave the first attempt's PTO due.
			if err := c.Receive(p.now, []Datagram{vn}); err != nil || c.State() != Active || c.Version() != scenario.to {
				t.Fatalf("restart: Receive=%v, State=%v, Version=%#x", err, c.State(), c.Version())
			}
			p.prepare()
			n = c.Send(p.now, p.packets[:])
			if n == 0 || binary.BigEndian.Uint32(p.packets[0].Data[1:5]) != scenario.to || c.spaces[0].next != uint64(n) {
				t.Fatal("restart did not send a fresh Initial flight")
			}
			_, dst, src, _ = longHeader(p.packets[0].Data)
			if bytes.Equal(dst, oldDst) || bytes.Equal(src, oldSrc) || c.NextTimeout() <= p.now {
				t.Fatal("restart retained connection IDs or the original PTO")
			}
			again := versionNegotiation(src, dst, scenario.from)
			if err := c.Receive(p.now, []Datagram{{Data: again}}); err != nil || c.Version() != scenario.to {
				t.Fatalf("acted on a second VN: %v, version %#x", err, c.Version())
			}
			if !scenario.wireServer {
				// Simulate a v2-only server by advertising v2 alone in TLS.
				p.endpoint = nil
				var err error
				p.server, err = NewServer(server, p.packets[0].Data)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { p.server.Close() })
				params := p.server.parameters()
				params[len(params)-13] = 8 // Version Information length, without v1.
				p.server.tls.SetTransportParameters(params[:len(params)-4])
				p.receiveServer(n)
				for range 100 {
					p.exchange()
					if c.Confirmed() && p.server.Confirmed() {
						return
					}
				}
				t.Fatal("v2 handshake did not complete")
			}
			p.receiveServer(n)
			finishFeatureHandshake(p)
		})
	}
}

func TestClientVersionNegotiationReplaysEarlyWrites(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, client.StartVersion2 = true, true
	server.EnableVersion2 = true
	client.EnableSessions, client.AllowEarlyData = true, true
	server.EnableSessions, server.AllowEarlyData = true, true
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	server.TLS.SetSessionTicketKeys([][32]byte{{1}})
	finishFeatureHandshake(newFeaturePair(t, client, server))

	server.EnableVersion2 = false
	p := newFeaturePair(t, client, server)
	c := p.client
	id, err := c.OpenStream()
	if err != nil || !c.EarlyReady() {
		t.Fatalf("expected a 0-RTT stream: %v", err)
	}
	request := []byte("GET /early\r\n")
	if _, err := c.Write(id, request, true); err != nil {
		t.Fatal(err)
	}
	p.sendClient()
	if !c.SessionInfo().EarlyData || c.dataSent != uint64(len(request)) {
		t.Fatal("first flight did not send the queued 0-RTT data")
	}
	p.sendServer()
	if c.Version() != Version1 || c.EarlyReady() || c.SessionInfo().EarlyData {
		t.Fatal("restart retained the first attempt's early-data state")
	}
	finishFeatureHandshake(p)
	var got [64]byte
	if n, fin := p.server.Read(id, got[:]); !fin || !bytes.Equal(got[:n], request) {
		t.Fatalf("restarted connection delivered %q with FIN=%t", got[:n], fin)
	}
}

func TestClientVersionNegotiationAuthenticatesRestart(t *testing.T) {
	for _, info := range []string{"", "6b3343cf", "6b3343cf6b3343cf00000001"} {
		c := Conn{versions: versionState{original: Version2, current: Version2, previous: Version1, enabled: true}}
		var params []byte
		if info != "" {
			data := hexBytes(t, info)
			params = append([]byte{versionInformation, byte(len(data))}, data...)
		}
		if err := c.peerParameters(params); err != errVersionNegotiation {
			t.Errorf("accepted unauthenticated restart with version information %q: %v", info, err)
		}
	}
}

func TestEndpointIgnoresVersionNegotiation(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	b := versionNegotiation([]byte("some DCID"), []byte("some SCID"), Version1)
	b = append(b, make([]byte, minInitialSize+3-len(b))...)
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram{Data: b}, p.peer}})
	p.prepare()
	if p.endpoint.Send(p.now, p.addressed[:]) != 0 {
		t.Fatal("server responded to VN")
	}
	for range p.endpoint.Connections() {
		t.Fatal("server opened a connection for VN")
	}
}

package quic

import (
	"bytes"
	"testing"
)

func TestClientInitialCIDSurvivesCorruptionAndPeerExpiry(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	var original, clientID []byte
	initials := 0
	p.drop = func(fromClient bool, d Datagram) bool {
		if !fromClient || d.Data[0]&0x80 == 0 || packetKind(d.Data[0], Version1) != 0 {
			return false
		}
		_, dst, src, ok := longHeader(d.Data)
		if !ok {
			t.Fatal("malformed client Initial")
		}
		if initials == 0 {
			original, clientID = bytes.Clone(dst), bytes.Clone(src)
		} else if !bytes.Equal(dst, original) || !bytes.Equal(src, clientID) {
			t.Fatal("client started another handshake before receiving a valid server Initial")
		}
		initials++
		if initials != 1 && p.now < 5e9 {
			// Leave the peer with the first ClientHello fragment.
			d.Data[len(d.Data)-1] ^= 1
		}
		return false
	}
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil {
		t.Fatal("peer did not accept the first ClientHello fragment")
	}
	firstServerID := bytes.Clone(p.server.LocalID())
	p.prepare()
	if p.endpoint.Send(p.now, p.addressed[:1]) != 1 {
		t.Fatal("missing server Initial ACK")
	}
	firstACK := p.addressed[0].Data
	firstACK[len(firstACK)-1] ^= 1
	if err := p.client.Receive(p.now, []Datagram{{Data: firstACK}}); err != nil {
		t.Fatal(err)
	}

	for p.now < 5e9 {
		p.now = p.client.NextTimeout()
		if p.now >= 5e9 {
			// Model the peer discarding the incomplete attempt while the
			// client's Initial PTO is still backed off.
			var err error
			p.endpoint, err = NewEndpoint(server, 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.endpoint.Close)
			p.server = nil
		}
		p.client.HandleTimeout(p.now)
		p.sendClient()
	}
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil || bytes.Equal(p.server.LocalID(), firstServerID) || initials < 3 {
		t.Fatal("peer did not re-admit the same client Initial with a fresh server CID")
	}
	p.drop = nil
	finishFeatureHandshake(p)
}

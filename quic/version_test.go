package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

// RFC 9369, Appendices A.3 and A.4.
func TestV2ServerInitialAndRetryVectors(t *testing.T) {
	cid := hexBytes(t, "8394c8f03e515708")
	_, secret := initialSecretsVersion(cid, Version2)
	var k packetKey
	if err := k.initVersion(tls.TLS_AES_128_GCM_SHA256, secret, Version2); err != nil {
		t.Fatal(err)
	}
	header := hexBytes(t, "d16b3343cf0008f067a5502a4262b50040750001")
	payload := hexBytes(t, `
		02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
		88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
		0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
		020304`)
	packet := k.aead.Seal(bytes.Clone(header), k.packetNonce(1), payload, header)
	mask := k.headerMask(packet[len(header)+2 : len(header)+18])
	expectHex(t, "server Initial header mask", mask[:5], "4dd92e91ea")
	packet[0] ^= mask[0] & 0xf
	packet[len(header)-2] ^= mask[1]
	packet[len(header)-1] ^= mask[2]
	expectHex(t, "protected server Initial", packet, `
		dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
		baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
		f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
		c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
		4bed8521e2e140`)
	expectHex(t, "Retry tag", retryTag(cid, hexBytes(t, "cf6b3343cf0008f067a5502a4262b5746f6b656e")),
		"c8646ce8bfe33952d955543665dcc7b6")
	for kind, first := range []byte{0xd0, 0xe0, 0xf0, 0xc0} {
		if longFirst(byte(kind), 0, Version2) != first || packetKind(first, Version2) != byte(kind) {
			t.Fatalf("incorrect v2 long header mapping for kind %d", kind)
		}
	}
}

func TestV2Handshake(t *testing.T) {
	for _, scenario := range []struct {
		name                    string
		direct, retry, serverV2 bool
		want                    uint32
	}{
		{"compatible", false, false, true, Version2},
		{"compatible after Retry", false, true, true, Version2},
		{"direct with Retry", true, true, true, Version2},
		{"v1 server", false, false, false, Version1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			client, server := featureConfigs(t)
			client.EnableVersion2, client.StartVersion2 = true, scenario.direct
			server.EnableVersion2, server.RequireRetry = scenario.serverV2, scenario.retry
			p := newFeaturePair(t, client, server)
			finishFeatureHandshake(p)
			if p.client.Version() != scenario.want || p.server.Version() != scenario.want || p.client.RetryReceived() != scenario.retry {
				t.Fatalf("client version %#x, server version %#x, Retry %t", p.client.Version(), p.server.Version(), p.client.RetryReceived())
			}
		})
	}
}

func TestVersionInformationValidation(t *testing.T) {
	for _, data := range []string{"", "00000001", "0000000100000000", "000000010000000101", "6b3343cf00000001"} {
		c := Conn{server: true, versions: versionState{original: Version1, current: Version1, enabled: true}}
		if err := c.peerVersionInformation(hexBytes(t, data)); err != errVersionNegotiation {
			t.Errorf("accepted invalid client parameter %q: %v", data, err)
		}
	}
	for _, versions := range []versionState{
		{original: Version1, current: Version2, enabled: true},
		{original: Version2, current: Version1, enabled: true},
		{original: Version2, current: Version2, enabled: true},
	} {
		c := Conn{versions: versions}
		if err := c.peerParameters(nil); err != errVersionNegotiation {
			t.Fatalf("accepted missing version information for %#x -> %#x: %v", versions.original, versions.current, err)
		}
	}
	c := Conn{versions: versionState{original: Version1, current: Version2, enabled: true}}
	if err := c.peerVersionInformation(binary.BigEndian.AppendUint32(nil, Version1)); err != errVersionNegotiation {
		t.Fatalf("accepted a v1 parameter during v2 handshake: %v", err)
	}
}

func TestV2TicketUsesNegotiatedVersion(t *testing.T) {
	client, server := featureConfigs(t)
	client.EnableVersion2, client.EnableSessions, client.AllowEarlyData = true, true, true
	server.EnableVersion2, server.EnableSessions, server.AllowEarlyData = true, true, true
	client.TLS.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	server.TLS.SetSessionTicketKeys([][32]byte{{1}})

	first := newFeaturePair(t, client, server)
	finishFeatureHandshake(first)
	if first.client.Version() != Version2 {
		t.Fatal("priming connection did not negotiate v2")
	}
	if _, ok := client.TLS.ClientSessionCache.Get("localhost"); ok {
		t.Fatal("v2 ticket was stored under a v1 cache key")
	}

	client.StartVersion2 = true
	resumed := newFeaturePair(t, client, server)
	if !resumed.client.EarlyReady() {
		t.Fatal("v2 ticket did not restore early-data keys")
	}
	finishFeatureHandshake(resumed)
	if !resumed.client.SessionInfo().Resumed || !resumed.server.SessionInfo().Resumed {
		t.Fatal("v2 session did not resume")
	}
}

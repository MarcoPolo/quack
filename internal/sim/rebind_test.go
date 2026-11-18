package sim

import (
	"bytes"
	"math/rand"
	"net/netip"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
)

func TestRebindWhileAmplificationBlocksDelayedACK(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	client, err := quic.NewClient(quic.Config{
		TLS: clientTLS, Random: rand.New(rand.NewSource(1)), InitialMaxStreamData: 2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	endpoint, err := quic.NewEndpoint(quic.Config{
		TLS: serverTLS, Random: rand.New(rand.NewSource(2)),
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()

	peer := netip.MustParseAddrPort("127.0.0.1:1234")
	var now quic.Time
	var packets [32]quic.Datagram
	var addressed [32]quic.AddressedDatagram
	var bufs [32][quic.DatagramSize]byte
	sendClient := func() {
		client.HandleTimeout(now)
		for i := range packets {
			packets[i].Data = bufs[i][:0]
		}
		n := client.Send(now, packets[:])
		for i, d := range packets[:n] {
			addressed[i] = quic.AddressedDatagram{Datagram: d, Addr: peer}
		}
		endpoint.Receive(now, addressed[:n])
	}
	sendServer := func() {
		endpoint.HandleTimeout(now)
		for i := range addressed {
			addressed[i].Data = bufs[i][:0]
		}
		n := endpoint.Send(now, addressed[:])
		for _, d := range addressed[:n] {
			if d.Addr == peer {
				if err := client.Receive(now, []quic.Datagram{d.Datagram}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	var server *quic.Conn
	for i := 0; i < 100; i++ {
		sendClient()
		sendServer()
		for server = range endpoint.Connections() {
		}
		if server != nil && client.Confirmed() && server.Confirmed() && !client.Pending() && !server.Pending() {
			break
		}
		now += 10e6
	}
	if server == nil || !server.Confirmed() || client.Pending() || server.Pending() {
		t.Fatal("handshake did not settle")
	}

	id, err := hq.Request(client, "/file")
	if err != nil {
		t.Fatal(err)
	}
	sendClient()

	payload := bytes.Repeat([]byte("rebinding"), 8192)
	got := make([]byte, len(payload))
	if _, err := server.Write(id, payload, true); err != nil {
		t.Fatal(err)
	}
	sendServer()
	now += 25e6
	sendClient() // ACK the initial data before changing the NAT port.
	n, fin := client.Read(id, got)
	if n != 2048 || fin {
		t.Fatalf("initial read = %d bytes, FIN %t", n, fin)
	}
	peer = netip.AddrPortFrom(peer.Addr(), peer.Port()+1)
	sendClient() // A small MAX_STREAM_DATA packet migrates the connection.
	if endpoint.PeerAddress(server) != peer {
		t.Fatal("server did not adopt the rebound port")
	}
	sendServer() // The small receive budget allows an unpadded challenge.
	now += 25e6
	sendServer()
	// The response is still in flight across the NAT. The owner needs a
	// future read deadline to receive it even though the delayed ACK is due.
	if deadline := endpoint.NextTimeout(); deadline <= now {
		t.Fatalf("amplification-blocked send left deadline %d at %d", deadline, now)
	}
	now += 5e6
	for i := 0; i < 1000 && !fin; i++ {
		sendClient()
		sendServer()
		read, end := client.Read(id, got[n:])
		n += read
		fin = end
		now += 1e6
	}
	if !fin || endpoint.PeerAddress(server) != peer || !bytes.Equal(payload, got) {
		t.Fatalf("rebound transfer received %d of %d bytes, FIN %t, peer %s", n, len(payload), fin, endpoint.PeerAddress(server))
	}
}

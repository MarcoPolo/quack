package udp_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestFetchSendsTLSFailureClose(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.ServerName = "wrong.example"
	client, server := loopback(t), loopback(t)
	endpoint, err := quic.NewEndpoint(quic.Config{TLS: serverTLS, Random: rand.Reader}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := server.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- udp.Fetch(ctx, client, server.LocalAddr().(*net.UDPAddr).AddrPort(), clientTLS, "/file", io.Discard, nil)
	}()
	start := time.Now()
	var in, out [quic.MaxDatagramSize]byte
	packets := []quic.AddressedDatagram{{Datagram: quic.Datagram{Data: out[:0]}}}
	for {
		n, addr, err := server.ReadFromUDPAddrPort(in[:])
		if err != nil {
			t.Fatal(err)
		}
		now := quic.Time(time.Since(start))
		endpoint.Receive(now, []quic.AddressedDatagram{{Datagram: quic.Datagram{Data: in[:n]}, Addr: addr}})
		var close *quic.PeerClose
		for c := range endpoint.Connections() {
			if errors.As(c.Err(), &close) {
				break
			}
		}
		if close != nil {
			if close.Application || close.Code != 0x12a {
				t.Fatalf("server received close %+v, want transport code 0x12a", close)
			}
			break
		}
		packets[0].Data = out[:0]
		for endpoint.Send(now, packets) != 0 {
			if _, err := server.WriteToUDPAddrPort(packets[0].Data, packets[0].Addr); err != nil {
				t.Fatal(err)
			}
			packets[0].Data = out[:0]
		}
	}
	var alert tls.AlertError
	if err := <-clientDone; !errors.As(err, &alert) || alert != 42 {
		t.Fatalf("client error = %v, want bad certificate alert", err)
	}
}

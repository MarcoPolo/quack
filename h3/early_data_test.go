package h3

import (
	"crypto/rand"
	"crypto/tls"
	"io"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
)

func TestEarlyRequests(t *testing.T) {
	for _, reduceSettings := range []bool{false, true} {
		name := "accept"
		if reduceSettings {
			name = "reduced_settings"
		}
		t.Run(name, func(t *testing.T) {
			clientTLS, serverTLS, err := testutil.TLS()
			if err != nil {
				t.Fatal(err)
			}
			clientTLS.NextProtos, serverTLS.NextProtos = []string{ALPN}, []string{ALPN}
			clientTLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			serverTLS.SetSessionTicketKeys([][32]byte{{1}})
			clientCfg := quic.Config{TLS: clientTLS, Random: rand.Reader, EnableSessions: true, AllowEarlyData: true}
			serverCfg := clientCfg
			serverCfg.TLS = serverTLS
			serverCfg.MaxDatagramFrameSize = 65535
			serverCfg.EarlyDataReplayCache = new(quic.EarlyDataReplayCache)
			ConfigureServerSessions(&serverCfg)

			var wire [16][quic.MaxDatagramSize]byte
			var packets [len(wire)]quic.Datagram
			var now quic.Time
			send := func(c *quic.Conn) []quic.Datagram {
				now += 1e6
				c.HandleTimeout(now)
				for i := range packets {
					packets[i].Data = wire[i][:0]
				}
				return packets[:c.Send(now, packets[:])]
			}
			receive := func(c *quic.Conn, flight []quic.Datagram) {
				t.Helper()
				if err := c.Receive(now, flight); err != nil {
					t.Fatal(err)
				}
			}
			newClient := func() *quic.Conn {
				t.Helper()
				c, err := quic.NewClient(clientCfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			startServer := func(client *quic.Conn, cfg quic.Config) *quic.Conn {
				t.Helper()
				flight := send(client)
				if len(flight) == 0 {
					t.Fatal("missing client Initial")
				}
				server, err := quic.NewServer(cfg, flight[0].Data)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { server.Close() })
				receive(server, flight)
				return server
			}
			client := newClient()
			server := startServer(client, serverCfg)
			for range 10 {
				receive(client, send(server))
				receive(server, send(client))
				if _, ok := clientTLS.ClientSessionCache.Get("localhost"); ok {
					break
				}
			}

			if reduceSettings {
				serverCfg.MaxDatagramFrameSize = 0
				serverCfg.SessionSettings = nil
				ConfigureServerSessions(&serverCfg)
			}
			client = newClient()
			if !client.EarlyReady() {
				t.Fatal("missing ticket permitting 0-RTT")
			}
			const path = "/?utm_source=savearoundtrip"
			queue := func(method string, fin bool, body []byte) uint64 {
				t.Helper()
				id, err := client.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				headers := encodeFields(nil, field{":method", method}, field{":scheme", "https"}, field{":authority", "localhost"}, field{":path", path})
				wire := appendFrame(nil, headersFrame, headers)
				if len(body) != 0 {
					wire = appendFrame(wire, dataFrame, body)
				}
				if _, err := client.Write(id, wire, fin); err != nil {
					t.Fatal(err)
				}
				return id
			}
			get := queue("GET", true, nil)
			post := queue("POST", true, []byte("upload"))
			datagram := queue(datagramMethod, false, nil)
			server = startServer(client, serverCfg)
			if server.Ready() || server.AcceptingEarlyData() == reduceSettings || server.SessionInfo().EarlyData == reduceSettings {
				t.Fatalf("before Finished: ready=%t, accepting=%t, session=%+v", server.Ready(), server.AcceptingEarlyData(), server.SessionInfo())
			}
			var requests []Request
			r := Responder{Handler: func(req Request) Reply {
				requests = append(requests, req)
				return Reply{Status: 200}
			}}
			defer r.Close()
			step := func() {
				t.Helper()
				if err := r.Step(server); err != nil {
					t.Fatal(err)
				}
			}
			step()
			if r.session.nextLocal != 0 {
				t.Fatal("opened a control stream before Finished")
			}
			receive(client, send(server))
			check := func(id uint64, want int) {
				t.Helper()
				var resp Response
				var scratch [128]byte
				fin, err := resp.Read(client, id, scratch[:], io.Discard)
				if err != nil || !fin || resp.Status() != want {
					t.Fatalf("stream %d: status=%d, FIN=%t, err=%v, want %d", id, resp.Status(), fin, err, want)
				}
			}
			if !reduceSettings {
				// No client packets have reached the server since its Initial flight.
				if len(requests) != 1 || requests[0].Path != path || !requests[0].EarlyData {
					t.Fatalf("requests before Finished: %+v", requests)
				}
				check(get, 200)
				check(post, 425)
				check(datagram, 425)
			} else if len(requests) != 0 {
				t.Fatalf("handled requests despite reduced settings: %+v", requests)
			}
			receive(server, send(client))
			if !server.Ready() || !server.SessionInfo().Resumed {
				t.Fatalf("handshake did not resume: %+v", server.SessionInfo())
			}
			more := queue("GET", true, nil)
			receive(server, send(client))
			step()
			receive(client, send(server))
			check(more, 200)
			if last := requests[len(requests)-1]; last.Method != "GET" || last.EarlyData || server.State() != quic.Active {
				t.Fatalf("request after handshake: %+v, state=%v", last, server.State())
			}
		})
	}
}

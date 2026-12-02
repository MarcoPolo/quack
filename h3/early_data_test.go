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
	for _, tc := range []struct {
		name                             string
		reduceSettings, restart, noEarly bool
	}{
		{name: "accept"},
		{name: "reduced settings", reduceSettings: true},
		{name: "unknown ticket key after restart", restart: true},
		{name: "resume without early data", noEarly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acceptEarly := !tc.reduceSettings && !tc.restart && !tc.noEarly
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

			if tc.reduceSettings {
				serverCfg.MaxDatagramFrameSize = 0
				serverCfg.SessionSettings = nil
				ConfigureServerSessions(&serverCfg)
			}
			if tc.restart {
				serverCfg.TLS = serverTLS.Clone()
				serverCfg.TLS.SetSessionTicketKeys([][32]byte{{2}})
				serverCfg.EarlyDataReplayCache = new(quic.EarlyDataReplayCache)
			}
			clientCfg.AllowEarlyData = !tc.noEarly
			client = newClient()
			if client.EarlyReady() == tc.noEarly {
				t.Fatalf("unexpected client 0-RTT readiness: %t", client.EarlyReady())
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
			var get, post, datagram uint64
			if !tc.noEarly {
				get = queue("GET", true, nil)
				post = queue("POST", true, []byte("upload"))
				datagram = queue(datagramMethod, false, nil)
			}
			server = startServer(client, serverCfg)
			if server.Ready() || server.AcceptingEarlyData() != acceptEarly || server.SessionInfo().EarlyData != acceptEarly || server.EarlyDataAccepted() != acceptEarly {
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
			if r.session.nextLocal != 3 {
				t.Fatal("missing server critical streams before client Finished")
			}
			receive(client, send(server))
			var cl Client
			if err := cl.Step(client); err != nil {
				t.Fatal(err)
			}
			if server.Confirmed() || !cl.session.settings || cl.session.peerCritical != [3]bool{true, true, true} {
				t.Fatal("client did not receive server SETTINGS and QPACK streams before sending Finished")
			}
			check := func(id uint64, want int) {
				t.Helper()
				var resp Response
				var scratch [128]byte
				fin, err := resp.Read(client, id, scratch[:], io.Discard)
				if err != nil || !fin || resp.Status() != want {
					t.Fatalf("stream %d: status=%d, FIN=%t, err=%v, want %d", id, resp.Status(), fin, err, want)
				}
			}
			if acceptEarly {
				// No client packets have reached the server since its Initial flight.
				if len(requests) != 1 || requests[0].Path != path || !requests[0].EarlyData {
					t.Fatalf("requests before Finished: %+v", requests)
				}
				check(get, 200)
				check(post, 425)
				check(datagram, 425)
			} else if len(requests) != 0 {
				t.Fatalf("handled requests before handshake despite 0-RTT rejection or no offer: %+v", requests)
			}
			receive(server, send(client))
			if !server.Ready() || server.SessionInfo().Resumed == tc.restart {
				t.Fatalf("unexpected handshake outcome: %+v", server.SessionInfo())
			}
			if tc.restart {
				for range 100 {
					step()
					receive(client, send(server))
					receive(server, send(client))
					if len(requests) >= 2 {
						break
					}
				}
				if len(requests) != 2 || requests[0].EarlyData || requests[1].EarlyData {
					t.Fatalf("replayed requests after restart: %+v", requests)
				}
				check(get, 200)
				check(post, 200)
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

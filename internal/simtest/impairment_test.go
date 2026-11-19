package simtest

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"

	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

// droppingConn discards selected writes as if they were lost on the wire.
type droppingConn struct {
	net.PacketConn
	drop          func([]byte, net.Addr) bool
	sent, dropped int
}

func (c *droppingConn) WriteTo(p []byte, to net.Addr) (int, error) {
	c.sent++
	if c.drop(p, to) {
		c.dropped++
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, to)
}

func seededLoss(seed uint64, percent int) func([]byte, net.Addr) bool {
	rng := rand.New(rand.NewPCG(seed, 1))
	return func([]byte, net.Addr) bool { return rng.IntN(100) < percent }
}

func TestImpairment(t *testing.T) {
	for _, c := range []struct {
		name  string
		loss  int
		burst bool
	}{
		{name: "random-1pct", loss: 1},
		{name: "random-5pct", loss: 5},
		{name: "burst", burst: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 1)
				n := newNetwork(30 * time.Millisecond)
				server := &droppingConn{
					PacketConn: packetConn{endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)},
					drop:       seededLoss(4, c.loss),
				}
				client := &droppingConn{
					PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)},
					drop:       seededLoss(5, c.loss),
				}
				if c.burst {
					server.drop = func([]byte, net.Addr) bool { return server.sent >= 150 && server.sent < 162 }
				}
				startNetwork(t, n)
				var stats quic.RecoveryStats
				startMServer(t, server, serverTLS, data, func(e udp.ServerEvent) { stats = e.Recovery })
				defer client.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				r := fetchM(ctx, client, clientTLS, nil, nil)
				r.check(t, data)
				r.log(t)
				synctest.Wait()
				if c.loss > 0 && (server.dropped == 0 || client.dropped == 0) {
					t.Fatal("expected random loss in each direction")
				}
				if c.burst && server.dropped != 12 {
					t.Fatalf("dropped %d in burst, want 12", server.dropped)
				}
				if stats.CongestionUndos != 0 {
					t.Errorf("undid %d reductions in the loss-only scenario", stats.CongestionUndos)
				}
				t.Logf("loss goodput_mbps=%.3f server_drops=%d client_drops=%d spurious_losses=%d congestion_events=%d undos=%d",
					r.rate(), server.dropped, client.dropped, stats.SpuriousLosses, stats.CongestionEvents, stats.CongestionUndos)
			})
		})
	}
}

func TestFragmentedServerFlightWithSecondDatagramLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		clientTLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		serverTLS.CurvePreferences = clientTLS.CurvePreferences
		// Enlarge the Handshake flight so that the first PTO can coalesce
		// only part of it with the missing ServerHello fragment.
		chain := &serverTLS.Certificates[0].Certificate
		for range 5 {
			*chain = append(*chain, (*chain)[0])
		}
		n := newNetwork(10 * time.Millisecond)
		var lastFlight time.Time
		flights := 0
		server := &droppingConn{
			PacketConn: packetConn{endpoint(n, serverAddr, fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				if b[0]&0x80 == 0 || b[0]&0x30 == 0 && len(b) < 1200 {
					return false // 1-RTT packets and standalone Initial ACKs.
				}
				now := time.Now()
				if now == lastFlight {
					return true
				}
				lastFlight = now
				flights++
				return flights > 3
			},
		}
		client := packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}
		defer client.Close()
		startNetwork(t, n)
		startMServer(t, server, serverTLS, data[:128], nil)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		r := fetchQ(ctx, client, clientTLS, nil)
		r.check(t, data[:128])
		synctest.Wait()
		if flights != 3 || server.dropped < 3 {
			t.Fatalf("got %d server flights and %d drops, want three flights with repeated loss", flights, server.dropped)
		}
	})
}

func TestClientProbesAfterInitialACKs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		clientTLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		serverTLS.CurvePreferences = clientTLS.CurvePreferences
		n := newNetwork(20 * time.Millisecond)
		const releaseAfter = 7 // Allow for PTOs with and without packets in flight.
		var initialRounds atomic.Int32
		var lastInitial time.Time
		var initials [releaseAfter]int
		client := &droppingConn{
			PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				if b[0]&0xf0 != 0xc0 || len(b) < 1200 {
					return false
				}
				round := initialRounds.Load()
				if now := time.Now(); now != lastInitial {
					lastInitial = now
					round = initialRounds.Add(1)
				}
				if round <= releaseAfter {
					initials[round-1]++
				}
				return false
			},
		}
		acksPassed := 0
		server := &droppingConn{
			PacketConn: packetConn{endpoint(n, serverAddr, fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				if b[0]&0x80 == 0 || initialRounds.Load() >= releaseAfter {
					return false
				}
				if b[0]&0x30 == 0 && len(b) < 1200 {
					acksPassed++ // Standalone Initial ACKs are unpadded on the server.
					return false
				}
				return true
			},
		}
		startNetwork(t, n)
		startMServer(t, server, serverTLS, data[:128], nil)
		defer client.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		r := fetchM(ctx, client, clientTLS, nil, nil)
		r.check(t, data[:128])
		synctest.Wait()
		singleProbes := 0
		for _, count := range initials[1:] {
			if count == 1 {
				singleProbes++
			}
		}
		if server.dropped == 0 || acksPassed < 3 || initials[0] != 2 || singleProbes < 3 {
			t.Fatalf("expected a split ClientHello and three single-probe rounds, got %v with %d server drops and %d ACKs", initials, server.dropped, acksPassed)
		}
	})
}

func TestRequestRecoveryWithOnlyPMTUFeedback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		data = data[:128]
		n := newNetwork(10 * time.Millisecond)
		var dropACKs atomic.Bool
		firstProbeDropped, repeatProbePassed := false, false
		ackDrops := 0
		server := &droppingConn{
			PacketConn: packetConn{endpoint(n, serverAddr, fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				if b[0]&0x80 != 0 {
					return false
				}
				if len(b) >= 1200 {
					if !firstProbeDropped {
						firstProbeDropped = true
						return true
					}
					repeatProbePassed = dropACKs.Load()
				}
				// After confirmation, standalone ACKs are the only small
				// server datagrams in this workload. The response is 128 bytes.
				if dropACKs.Load() && len(b) < 64 {
					ackDrops++
					return true
				}
				return false
			},
		}
		startNetwork(t, n)
		startMServer(t, server, serverTLS, data, nil)
		peer := net.UDPAddrFromAddrPort(serverAddr)
		sock := packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}
		defer sock.Close()
		client, err := quic.NewClient(quic.Config{TLS: clientTLS, Random: cryptorand.Reader, PathUDPPayloadLimit: 1200})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		start := time.Now()
		now := func() quic.Time { return quic.Time(time.Since(start)) }
		if err := sock.SetReadDeadline(start.Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var wire [quic.DatagramSize]byte
		out := []quic.Datagram{{Data: wire[:0]}}
		send := func() {
			t.Helper()
			for client.Send(now(), out) == 1 {
				if _, err := sock.WriteTo(out[0].Data, peer); err != nil {
					t.Fatal(err)
				}
			}
		}
		receive := func() {
			t.Helper()
			n, _, err := sock.ReadFrom(wire[:])
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Receive(now(), []quic.Datagram{{Data: wire[:n]}}); err != nil {
				t.Fatal(err)
			}
		}
		for !client.Confirmed() {
			send()
			receive()
		}
		send()
		dropACKs.Store(true)
		id, err := hq.Request(client, "/file")
		if err != nil {
			t.Fatal(err)
		}
		if client.Send(now(), out) != 1 || out[0].Data[0]&0x80 != 0 {
			t.Fatal("missing first 1-RTT request packet to drop")
		}
		// Later incomplete requests elicit ACKs without generating responses.
		for range 3 {
			id, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write(id, []byte("GET "), false); err != nil {
				t.Fatal(err)
			}
		}
		send()
		// Drive the client without PTO so only received ACKs can recover the request.
		var got [128]byte
		read := 0
		for {
			receive()
			send()
			n, fin := client.Read(id, got[read:])
			read += n
			if fin {
				break
			}
		}
		synctest.Wait()
		if !firstProbeDropped || ackDrops == 0 || !repeatProbePassed || !bytes.Equal(got[:read], data) {
			t.Fatalf("first probe dropped=%t, standalone ACK drops=%d, later probe passed=%t, response bytes=%d",
				firstProbeDropped, ackDrops, repeatProbePassed, read)
		}
	})
}

func TestResponseRecoveryAtFirstPTO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		data = data[:128]
		n := newNetwork(20 * time.Millisecond)
		startNetwork(t, n)
		clientSock := packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}
		serverSock := packetConn{endpoint(n, serverAddr, fastLink, fastLink)}
		defer clientSock.Close()
		defer serverSock.Close()
		start := time.Now()
		now := func() quic.Time { return quic.Time(time.Since(start)) }
		clientPeer, serverPeer := net.UDPAddrFromAddrPort(clientAddr(9000)), net.UDPAddrFromAddrPort(serverAddr)
		for _, sock := range []packetConn{clientSock, serverSock} {
			if err := sock.SetReadDeadline(start.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		client, err := quic.NewClient(quic.Config{TLS: clientTLS, Random: cryptorand.Reader, MaxUDPPayloadSize: 1200})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		serverConfig := quic.Config{TLS: serverTLS, Random: cryptorand.Reader, MaxUDPPayloadSize: 1200}
		var wire [8][quic.DatagramSize]byte
		var packets [len(wire)]quic.Datagram
		send := func(c *quic.Conn) []quic.Datagram {
			for i := range packets {
				packets[i].Data = wire[i][:0]
			}
			return packets[:c.Send(now(), packets[:])]
		}
		deliver := func(from, to packetConn, peer net.Addr, datagrams []quic.Datagram, dst *quic.Conn) {
			t.Helper()
			for _, d := range datagrams {
				if _, err := from.WriteTo(d.Data, peer); err != nil {
					t.Fatal(err)
				}
			}
			for range datagrams {
				var buf [quic.DatagramSize]byte
				n, _, err := to.ReadFrom(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				if err := dst.Receive(now(), []quic.Datagram{{Data: buf[:n]}}); err != nil {
					t.Fatal(err)
				}
			}
		}
		initials := send(client)
		if len(initials) == 0 {
			t.Fatal("missing client Initial")
		}
		server, err := quic.NewServer(serverConfig, initials[0].Data)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		deliver(clientSock, serverSock, serverPeer, initials, server)
		for range 10 {
			deliver(serverSock, clientSock, clientPeer, send(server), client)
			deliver(clientSock, serverSock, serverPeer, send(client), server)
			if client.Confirmed() && server.Confirmed() && !client.Pending() && !server.Pending() {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !client.Confirmed() || !server.Confirmed() || client.Pending() || server.Pending() {
			t.Fatal("handshake did not settle")
		}
		id, err := hq.Request(client, "/file")
		if err != nil {
			t.Fatal(err)
		}
		deliver(clientSock, serverSock, serverPeer, send(client), server)

		// Lose an older PING, the response, and the second PTO datagram.
		if updated, err := server.UpdateKeys(); err != nil || !updated {
			t.Fatalf("starting key update: updated=%t, err=%v", updated, err)
		}
		if got := len(send(server)); got != 1 {
			t.Fatalf("sent %d datagrams, want one key update PING", got)
		}
		if _, err := server.Write(id, data, true); err != nil {
			t.Fatal(err)
		}
		sentAt := now()
		if got := len(send(server)); got != 1 {
			t.Fatalf("sent %d datagrams, want one response", got)
		}
		at := server.NextTimeout()
		pto := time.Duration(at - sentAt)
		if pto <= 0 || pto >= 250*time.Millisecond {
			t.Fatalf("unexpected response PTO %v", pto)
		}
		time.Sleep(pto)
		server.HandleTimeout(now())
		probes := send(server)
		if len(probes) != 2 {
			t.Fatalf("sent %d datagrams, want two PTO probes", len(probes))
		}
		deliver(serverSock, clientSock, clientPeer, probes[:1], client)
		var got [128]byte
		read, fin := client.Read(id, got[:])
		if !fin || !bytes.Equal(got[:read], data) {
			t.Fatalf("first surviving PTO probe delivered %d bytes, FIN=%t", read, fin)
		}
		if elapsed := time.Duration(now() - sentAt); elapsed >= 2*pto {
			t.Fatalf("response recovered in %v, want less than twice the PTO (%v)", elapsed, pto)
		}
	})
}

func TestEarlyRequestWithClientFinishedLoss(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		name := "PTO"
		if duplicate {
			name = "duplicate server CRYPTO"
		}
		t.Run(name, func(t *testing.T) {
			testEarlyRequestWithClientFinishedLoss(t, duplicate)
		})
	}
}

func testEarlyRequestWithClientFinishedLoss(t *testing.T, duplicate bool) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		data = data[:128]
		n := newNetwork(10 * time.Millisecond)
		server := packetConn{endpoint(n, serverAddr, fastLink, fastLink)}
		dropFinished := 3
		if duplicate {
			dropFinished = 1
		}
		finished, application := 0, 0
		sock := &droppingConn{
			PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				if b[0]&0x80 == 0 {
					application++
				} else if b[0]&0x30 == 0x20 { // QUIC v1 Handshake
					finished++
					return finished <= dropFinished
				}
				return false
			},
		}
		startNetwork(t, n)
		startMServer(t, server, serverTLS, data, nil)
		defer sock.Close()

		client, err := quic.NewClient(quic.Config{TLS: clientTLS, Random: cryptorand.Reader, PathUDPPayloadLimit: 1200})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		peer := net.UDPAddrFromAddrPort(serverAddr)
		start := time.Now()
		now := func() quic.Time { return quic.Time(time.Since(start)) }
		if err := sock.SetReadDeadline(start.Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var wire [quic.DatagramSize]byte
		out := []quic.Datagram{{Data: wire[:0]}}
		send := func() {
			t.Helper()
			for client.Send(now(), out) == 1 {
				if _, err := sock.WriteTo(out[0].Data, peer); err != nil {
					t.Fatal(err)
				}
			}
		}
		receive := func() {
			t.Helper()
			n, _, err := sock.ReadFrom(wire[:])
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Receive(now(), []quic.Datagram{{Data: wire[:n]}}); err != nil {
				t.Fatal(err)
			}
		}
		for !client.Ready() {
			send()
			receive()
		}
		id, err := hq.Request(client, "/file")
		if err != nil {
			t.Fatal(err)
		}
		send()
		if finished != 1 || application != 2 {
			t.Fatalf("first flight sent %d Finished and %d application datagrams", finished, application)
		}
		sentAt := now()
		pto := client.NextTimeout() - sentAt
		if pto <= 0 || pto >= quic.Time(250*time.Millisecond) {
			t.Fatalf("unexpected Handshake PTO %v", time.Duration(pto))
		}
		if duplicate {
			// The server received none of our Handshake packets. Its PTO
			// retransmits CRYPTO without an ACK for Finished. Drive receive
			// and send without firing the client's timer in this case.
			for finished == 1 {
				receive()
				send()
			}
		} else {
			for range 2 {
				deadline := client.NextTimeout()
				if deadline >= quic.Time(3*time.Second) {
					t.Fatal("missing Handshake PTO")
				}
				time.Sleep(time.Duration(deadline - now()))
				client.HandleTimeout(now())
				send()
			}
		}
		if finished <= dropFinished || sock.dropped != dropFinished || application != 2 {
			t.Fatalf("sent %d Finished (%d dropped) and %d application datagrams", finished, sock.dropped, application)
		}

		// Read until FIN without sending any more client packets.
		var got [128]byte
		read := 0
		for {
			receive()
			n, fin := client.Read(id, got[read:])
			read += n
			if fin {
				break
			}
		}
		if !bytes.Equal(got[:read], data) {
			t.Fatalf("received %d response bytes, want %d matching bytes", read, len(data))
		}
		if duplicate && now()-sentAt > 2*pto {
			t.Fatalf("Finished recovery and response took %v, want at most two PTO periods (%v)", time.Duration(now()-sentAt), time.Duration(2*pto))
		}
		if duplicate {
			t.Logf("duplicate CRYPTO recovered Finished and the response in %v (PTO %v)", time.Duration(now()-sentAt), time.Duration(pto))
		}
	})
}

func TestFetchProbesRequestWithUnacknowledgedFinished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 1)
		data = data[:128]
		n := newNetwork(10 * time.Millisecond)
		var finishedLost atomic.Bool
		server := &droppingConn{
			PacketConn: packetConn{endpoint(n, serverAddr, fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				// Drive the client's PTO without help from duplicate CRYPTO.
				return finishedLost.Load() && b[0]&0xf0 == 0xe0
			},
		}
		var firstFinished, retry time.Time
		shortBeforeRetry := 0
		responseStarted := false
		sock := &droppingConn{
			PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)},
			drop: func(b []byte, _ net.Addr) bool {
				switch {
				case b[0]&0xf0 == 0xe0: // QUIC v1 Handshake.
					if firstFinished.IsZero() {
						firstFinished = time.Now()
						finishedLost.Store(true)
						return true
					}
					if retry.IsZero() {
						retry = time.Now()
					}
				case b[0]&0x80 == 0 && !firstFinished.IsZero() && !responseStarted:
					if retry.IsZero() {
						shortBeforeRetry++
					}
					// Lose standalone 1-RTT until the request arrives
					// alongside a Handshake probe.
					return true
				}
				return false
			},
		}
		startNetwork(t, n)
		startMServer(t, server, serverTLS, data, nil)
		defer sock.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		r := fetchM(ctx, sock, clientTLS, func(int) { responseStarted = true }, nil)
		if shortBeforeRetry != 2 {
			t.Fatalf("sent %d 1-RTT packets before retrying Finished, want CID and request", shortBeforeRetry)
		}
		r.check(t, data)
		// The request should arrive with the Handshake probes, so there
		// is no need to wait for another PTO after confirmation.
		if elapsed := r.end.Sub(retry); elapsed >= 30*time.Millisecond {
			t.Fatalf("response arrived %v after the first Finished retry, want less than 30ms", elapsed)
		}
		t.Logf("first Finished retry after %v, response complete %v later", retry.Sub(firstFinished), r.end.Sub(retry))
	})
}

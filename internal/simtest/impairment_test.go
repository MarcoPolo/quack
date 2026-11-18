package simtest

import (
	"context"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"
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
		name          string
		loss          int
		burst, jitter bool
	}{
		{name: "random-1pct", loss: 1},
		{name: "random-5pct", loss: 5},
		{name: "burst", burst: true},
		{name: "reorder", jitter: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 1)
				n := newNetwork(30 * time.Millisecond)
				var overtakes int
				if c.jitter {
					var packets int
					var latestDelivery time.Time
					n.LatencyFunc = func(p *simnet.Packet) time.Duration {
						delay := 15 * time.Millisecond
						if p.From.(*net.UDPAddr).Port == int(serverAddr.Port()) {
							packets++
							if packets%23 == 0 {
								delay += 7 * time.Millisecond
							}
							delivery := time.Now().Add(delay)
							if delivery.Before(latestDelivery) {
								overtakes++
							} else {
								latestDelivery = delivery
							}
						}
						return delay
					}
				}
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
				startMServer(t, server, serverTLS, data, nil)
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
				if c.jitter {
					if overtakes == 0 {
						t.Fatal("jitter did not cause packet reordering")
					}
					t.Logf("%d datagrams scheduled ahead of earlier datagrams", overtakes)
				}
				t.Logf("dropped datagrams: server %d, client %d", server.dropped, client.dropped)
			})
		})
	}
}

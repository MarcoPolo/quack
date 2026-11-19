package simtest

import (
	"context"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"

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

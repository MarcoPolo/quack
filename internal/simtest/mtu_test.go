package simtest

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestMTU(t *testing.T) {
	for _, c := range []struct {
		name   string
		ipMTU  int
		shrink bool
	}{
		{"1280", 1280, false},
		{"1400", 1400, false},
		{"1500-to-1280", 1280, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 10)
				const ipv4UDPOverhead = 20 + 8
				target := c.ipMTU - ipv4UDPOverhead
				initial := target
				if c.shrink {
					initial = 1500 - ipv4UDPOverhead
				}
				var ceiling atomic.Int64
				ceiling.Store(int64(initial))
				// The pinned link driver uses MTU for burst and quantum but
				// does not reject oversized packets before reserving tokens.
				// Drop them here so the sender sees a silent MTU black hole.
				drop := func(p []byte, _ net.Addr) bool { return len(p) > int(ceiling.Load()) }
				n := newNetwork(30 * time.Millisecond)
				bottleneck := simnet.LinkSettings{BitsPerSecond: 10 * mbps, MTU: initial}
				fast := fastLink
				fast.MTU = initial
				server := &droppingConn{PacketConn: packetConn{endpoint(n, serverAddr, bottleneck, fast)}, drop: drop}
				client := &droppingConn{PacketConn: packetConn{endpoint(n, clientAddr(9000), fast, fast)}, drop: drop}
				startNetwork(t, n)
				defer client.Close()
				var sizes []int
				startMServer(t, server, serverTLS, data, func(e udp.ServerEvent) {
					if len(sizes) == 0 || sizes[len(sizes)-1] != e.PLPMTU {
						sizes = append(sizes, e.PLPMTU)
					}
				})
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				var clientMTU int
				r := fetchM(ctx, client, clientTLS, func(loaded int) {
					if c.shrink && loaded >= len(data)/5 {
						ceiling.Store(int64(target))
					}
				}, func(e udp.ClientEvent) { clientMTU = e.PLPMTU })
				r.check(t, data)
				r.log(t)
				synctest.Wait()
				t.Logf("payload limit %d, server PLPMTUs %v, client PLPMTU %d, dropped %d/%d",
					target, sizes, clientMTU, server.dropped, client.dropped)
				serverMTU := sizes[len(sizes)-1]
				if serverMTU > target || serverMTU < target-7 || server.dropped == 0 {
					t.Fatalf("server did not discover payload limit %d", target)
				}
				if c.shrink {
					sawFull, fellBack := false, false
					for _, size := range sizes {
						sawFull = sawFull || size == quic.DatagramSize
						fellBack = fellBack || (sawFull && size == 1200)
					}
					if !fellBack {
						t.Fatal("server did not return to the base PLPMTU after the shrink")
					}
				} else if clientMTU > target || clientMTU < target-7 || client.dropped == 0 {
					t.Fatalf("client did not discover payload limit %d", target)
				}
			})
		})
	}
}

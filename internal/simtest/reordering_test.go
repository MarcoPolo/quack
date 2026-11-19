package simtest

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestReordering(t *testing.T) {
	for _, pair := range []struct {
		name             string
		qServer, qClient bool
	}{
		{name: "m-quic_to_m-quic"},
		{name: "quic-go_to_quic-go", qServer: true, qClient: true},
		{name: "quic-go_to_m-quic", qServer: true},
		{name: "m-quic_to_quic-go", qClient: true},
	} {
		for _, mode := range []string{"baseline", "reordered"} {
			t.Run(pair.name+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					clientTLS, serverTLS, data := workload(t, 1)
					n := newNetwork(30 * time.Millisecond)
					var overtakes int
					if mode == "reordered" {
						n.LatencyFunc = reorderingDelay(&overtakes)
					}
					server := packetConn{endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)}
					client := packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}
					startNetwork(t, n)
					defer client.Close()

					var serverStats, clientStats quic.RecoveryStats
					if pair.qServer {
						startQServer(t, server, serverTLS, data)
					} else {
						startMServer(t, server, serverTLS, data, func(e udp.ServerEvent) { serverStats = e.Recovery })
					}
					ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
					defer cancel()
					var r transfer
					if pair.qClient {
						r = fetchQ(ctx, client, clientTLS, nil)
					} else {
						r = fetchM(ctx, client, clientTLS, nil, func(e udp.ClientEvent) { clientStats = e.Recovery })
					}
					r.check(t, data)
					synctest.Wait()
					t.Logf("reordering pair=%s mode=%s goodput_mbps=%.3f overtakes=%d", pair.name, mode, r.rate(), overtakes)
					if !pair.qServer {
						logRecovery(t, "server", serverStats)
					}
					if !pair.qClient {
						logRecovery(t, "client", clientStats)
					}
					if !pair.qServer && !pair.qClient && mode == "reordered" {
						if overtakes == 0 {
							t.Fatal("jitter did not cause packet reordering")
						}
						if r.rate() < 7 {
							t.Errorf("reordered goodput %.3f Mbit/s, want at least 7", r.rate())
						}
						if serverStats.CongestionUndos == 0 {
							t.Error("reordering did not exercise CUBIC undo")
						}
					}
				})
			})
		}
	}
}

func logRecovery(t *testing.T, role string, s quic.RecoveryStats) {
	t.Helper()
	t.Logf("recovery role=%s spurious_losses=%d congestion_events=%d undos=%d",
		role, s.SpuriousLosses, s.CongestionEvents, s.CongestionUndos)
}

func reorderingDelay(overtakes *int) func(*simnet.Packet) time.Duration {
	var packets int
	var latestDelivery time.Time
	return func(p *simnet.Packet) time.Duration {
		delay := 15 * time.Millisecond
		if p.From.(*net.UDPAddr).Port == int(serverAddr.Port()) {
			packets++
			if packets%23 == 0 {
				delay += 7 * time.Millisecond
			}
			delivery := time.Now().Add(delay)
			if delivery.Before(latestDelivery) {
				*overtakes++
			} else {
				latestDelivery = delivery
			}
		}
		return delay
	}
}

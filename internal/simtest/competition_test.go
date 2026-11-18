package simtest

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"
)

// serverPort gives one transport its own receive queue while all writes
// still pass through the physical server endpoint's single uplink.
type serverPort struct {
	packetConn
	physical net.PacketConn
}

func (p serverPort) WriteTo(b []byte, addr net.Addr) (int, error) {
	return p.physical.WriteTo(b, addr)
}

func splitServer(t *testing.T, physical net.PacketConn, peers [2]netip.AddrPort) [2]net.PacketConn {
	t.Helper()
	var ports [2]net.PacketConn
	var ingress [2]*simnet.SimConn
	for i, addr := range peers {
		queue := simnet.NewBlockingSimConn(net.UDPAddrFromAddrPort(serverAddr))
		ports[i] = serverPort{packetConn{queue}, physical}
		ingress[i] = simnet.NewSimConn(net.UDPAddrFromAddrPort(addr))
		ingress[i].SetUpPacketReceiver(queue)
	}
	done := make(chan error, 1)
	go func() {
		var buf [1500]byte
		for {
			n, from, err := physical.ReadFrom(buf[:])
			if err != nil {
				done <- err
				return
			}
			source := from.(*net.UDPAddr).AddrPort()
			peer := netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
			for i, expected := range peers {
				if peer == expected {
					if _, err := ingress[i].WriteTo(buf[:n], physical.LocalAddr()); err != nil {
						done <- err
						return
					}
					break
				}
			}
		}
	}()
	t.Cleanup(func() {
		for _, p := range ports {
			p.Close()
		}
		physical.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("dispatch shared socket: %v", err)
		}
	})
	return ports
}

func TestCompetition(t *testing.T) {
	for _, c := range []struct {
		name    string
		buckets int
		qgo     [2]bool
		stagger time.Duration
	}{
		{name: "m-m-CoDel", buckets: 1},
		{name: "m-m-FQCoDel"},
		{name: "m-first", buckets: 1, qgo: [2]bool{false, true}, stagger: 500 * time.Millisecond},
		{name: "qgo-first", buckets: 1, qgo: [2]bool{true, false}, stagger: 500 * time.Millisecond},
		{name: "qgo-qgo", buckets: 1, qgo: [2]bool{true, true}, stagger: 500 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 10)
				n := newNetwork(30 * time.Millisecond)
				server := packetConn{endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps, FlowBucketCount: c.buckets}, fastLink)}
				peers := [2]netip.AddrPort{clientAddr(9000), clientAddr(9001)}
				clients := [2]packetConn{
					{endpoint(n, peers[0], fastLink, fastLink)},
					{endpoint(n, peers[1], fastLink, fastLink)},
				}
				startNetwork(t, n)
				if c.qgo[0] != c.qgo[1] {
					ports := splitServer(t, server, peers)
					for i, port := range ports {
						if c.qgo[i] {
							startQServer(t, port, serverTLS, data)
						} else {
							startMServer(t, port, serverTLS, data, nil)
						}
					}
				} else if c.qgo[0] {
					startQServer(t, server, serverTLS, data)
				} else {
					startMServer(t, server, serverTLS, data, nil)
				}

				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
				defer cancel()
				var received [2]atomic.Int64
				var done [2]chan transfer
				for i, client := range clients {
					done[i] = make(chan transfer, 1)
					go func() {
						defer client.Close()
						if i == 1 {
							time.Sleep(c.stagger)
						}
						progress := func(n int) { received[i].Store(int64(n)) }
						if c.qgo[i] {
							done[i] <- fetchQ(ctx, client, clientTLS, progress)
						} else {
							done[i] <- fetchM(ctx, client, clientTLS, progress, nil)
						}
					}()
				}

				// Measure both during the same interval, after startup and
				// before either can finish even with the entire bottleneck.
				const window = 6 * time.Second
				time.Sleep(2 * time.Second)
				synctest.Wait()
				before := [2]int64{received[0].Load(), received[1].Load()}
				time.Sleep(window)
				synctest.Wait()
				rates := [2]float64{}
				for i := range rates {
					rates[i] = float64(8*(received[i].Load()-before[i])) / window.Seconds() / mbps
				}
				a, b := rates[0], rates[1]
				total := a + b
				jain := total * total / (2 * (a*a + b*b))
				t.Logf("overlap goodput %.3f / %.3f Mbit/s, first share %.1f%%, Jain %.3f", a, b, 100*a/total, jain)
				for _, ch := range done {
					r := <-ch
					r.check(t, data)
					r.log(t)
				}
				if !c.qgo[0] && !c.qgo[1] && jain < .90 {
					t.Errorf("Jain index %.3f below 0.90", jain)
				}
				if a < .5 || b < .5 || total < 7 {
					t.Errorf("insufficient progress during overlap: %.3f / %.3f Mbit/s", a, b)
				}
			})
		})
	}
}

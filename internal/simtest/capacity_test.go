package simtest

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"
)

func TestHandshake(t *testing.T) {
	for _, c := range []struct {
		rate int
		rtt  time.Duration
	}{
		{1, 10 * time.Millisecond},
		{10, 30 * time.Millisecond},
		{100, 100 * time.Millisecond},
	} {
		t.Run(fmt.Sprintf("%dMbps/%v", c.rate, c.rtt), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := singleDownload(t, c.rate, c.rtt, 1)
				// Allow three round trips plus four full datagrams through the bottleneck.
				bound := 3*c.rtt + 4*1500*8*time.Second/time.Duration(c.rate*mbps)
				if elapsed := r.confirmed.Sub(r.start); elapsed <= 0 || elapsed > bound {
					t.Fatalf("handshake took %v, bound %v", elapsed, bound)
				}
			})
		})
	}
}

func TestCapacity(t *testing.T) {
	for _, c := range []struct {
		rate     int
		rtt      time.Duration
		fraction float64
	}{
		{10, 30 * time.Millisecond, .90},
		{50, 30 * time.Millisecond, .75},
		{10, 100 * time.Millisecond, .75},
		{50, 100 * time.Millisecond, .55},
	} {
		t.Run(fmt.Sprintf("%dMbps/%v", c.rate, c.rtt), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := singleDownload(t, c.rate, c.rtt, 10)
				if min := float64(c.rate) * c.fraction; r.rate() < min {
					t.Fatalf("goodput %.3f Mbit/s, minimum %.3f", r.rate(), min)
				}
			})
		})
	}
}

func singleDownload(t *testing.T, rate int, rtt time.Duration, size int) transfer {
	t.Helper()
	clientTLS, serverTLS, data := workload(t, size)
	n := newNetwork(rtt)
	server := endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: rate * mbps}, fastLink)
	client := endpoint(n, clientAddr(9000), fastLink, fastLink)
	startNetwork(t, n)
	startMServer(t, packetConn{server}, serverTLS, data, nil)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r := fetchM(ctx, packetConn{client}, clientTLS, nil, nil)
	r.check(t, data)
	r.log(t)
	return r
}

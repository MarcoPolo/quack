package simtest

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"origin.cursor.com/marcopolo/m-quic/udp"

	"github.com/marcopolo/simnet"
)

// The fetch loop owns this wrapper. It switches sockets from the response
// writer, between successive calls to ReadFrom and WriteTo.
type rebindingConn struct{ net.PacketConn }

func (c *rebindingConn) rebind(next net.PacketConn) {
	c.PacketConn.Close()
	c.PacketConn = next
}

func TestRebinding(t *testing.T) {
	for _, c := range []struct {
		name string
		addr netip.AddrPort
	}{
		{"port", clientAddr(9001)},
		{"address", netip.MustParseAddrPort("192.0.2.3:9000")},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 2)
				n := newNetwork(30 * time.Millisecond)
				server := endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)
				client := &rebindingConn{packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}}
				startNetwork(t, n)
				defer client.Close()
				var probing, validated time.Time
				startMServer(t, packetConn{server}, serverTLS, data, func(e udp.ServerEvent) {
					if e.PeerAddress != c.addr {
						return
					}
					if !e.PathValidated && probing.IsZero() {
						probing = time.Now()
					}
					if e.PathValidated && validated.IsZero() {
						validated = time.Now()
					}
				})
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				var switched time.Time
				r := fetchM(ctx, client, clientTLS, func(loaded int) {
					if loaded >= len(data)/4 && switched.IsZero() {
						switched = time.Now()
						client.rebind(packetConn{endpoint(n, c.addr, fastLink, fastLink)})
					}
				}, nil)
				r.check(t, data)
				r.log(t)
				synctest.Wait()
				if switched.IsZero() || probing.IsZero() || validated.IsZero() || probing.Before(switched) ||
					!validated.After(probing) || !validated.Before(r.end) {
					t.Fatalf("switch at %v, probing at %v, validation at %v, FIN at %v",
						switched, probing, validated, r.end)
				}
				t.Logf("validated rebound path %v after switch", validated.Sub(switched))
			})
		})
	}
}

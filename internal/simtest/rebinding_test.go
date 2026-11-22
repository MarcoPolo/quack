package simtest

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"

	"github.com/marcopolo/simnet"
	qgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Tests can replace the socket from the fetch loop's response writer.
type rebindingConn struct {
	net.PacketConn
	replaced               bool
	writesAfterReplacement int
}

func (c *rebindingConn) replaceSocket(next net.PacketConn) {
	c.PacketConn.Close()
	c.PacketConn = next
	c.replaced = true
}

func (c *rebindingConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if c.replaced {
		c.writesAfterReplacement++
	}
	return c.PacketConn.WriteTo(data, addr)
}

// Apply the server's drop policy using the parameters decoded from the ClientHello.
type migrationPolicyConn struct {
	net.PacketConn
	original netip.AddrPort
	params   atomic.Pointer[qlog.ParametersSet]
	dropped  atomic.Int64
}

func (c *migrationPolicyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		p := c.params.Load()
		if err != nil || p == nil || !p.DisableActiveMigration || addr.(*net.UDPAddr).AddrPort() == c.original {
			return n, addr, err
		}
		c.dropped.Add(1)
	}
}

type migrationPolicyTrace struct{ server *migrationPolicyConn }

func (r migrationPolicyTrace) AddProducer() qlogwriter.Recorder { return r }
func (r migrationPolicyTrace) Close() error                     { return nil }

func (r migrationPolicyTrace) RecordEvent(event qlogwriter.Event) {
	if p, ok := event.(qlog.ParametersSet); ok && p.Initiator == qlog.InitiatorRemote {
		r.server.params.Store(&p)
	}
}

func TestRebindingWithPeerHonoringDisableActiveMigration(t *testing.T) {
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
				old := clientAddr(9000)
				server := &migrationPolicyConn{
					PacketConn: packetConn{endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)},
					original:   old,
				}
				client := &rebindingConn{PacketConn: packetConn{endpoint(n, old, fastLink, fastLink)}}
				startNetwork(t, n)
				defer client.Close()
				startQServerWithConfig(t, server, serverTLS, data, &qgo.Config{
					Tracer: func(context.Context, bool, qgo.ConnectionID) qlogwriter.Trace {
						return migrationPolicyTrace{server}
					},
				})
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				var switched time.Time
				r := fetchM(ctx, client, clientTLS, func(loaded int) {
					if loaded >= len(data)/4 && switched.IsZero() {
						switched = time.Now()
						client.replaceSocket(packetConn{endpoint(n, c.addr, fastLink, fastLink)})
					}
				}, nil)
				if server.params.Load() == nil {
					t.Fatal("server did not decode the client's transport parameters")
				}
				if r.err != nil {
					t.Fatalf("download stopped at %d of %d bytes with %d datagrams dropped by the migration policy: %v",
						r.size, len(data), server.dropped.Load(), r.err)
				}
				r.check(t, data)
				if switched.IsZero() || !r.end.After(switched) {
					t.Fatalf("switch at %v, FIN at %v", switched, r.end)
				}
			})
		})
	}
}

// Keep the server from validating the new binding until it decodes an
// ack-eliciting packet on that path. Packets to the old port go to the closed
// socket normally.
type ackElicitingRebind struct {
	net.PacketConn
	next    *net.UDPAddr
	mu      sync.Mutex
	held    []byte
	allowed time.Time
}

func (c *ackElicitingRebind) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if c.allowed.IsZero() && addr.(*net.UDPAddr).AddrPort() == c.next.AddrPort() {
		c.held = append(c.held[:0], b...)
		c.mu.Unlock()
		return len(b), nil
	}
	c.mu.Unlock()
	return c.PacketConn.WriteTo(b, addr)
}

type rebindTrace struct {
	t      *testing.T
	server *ackElicitingRebind
}

func (r rebindTrace) AddProducer() qlogwriter.Recorder { return r }
func (r rebindTrace) Close() error                     { return nil }

func (r rebindTrace) RecordEvent(event qlogwriter.Event) {
	p, ok := event.(qlog.PacketReceived)
	// A nonempty tuple identifies the alternate path before validation.
	if !ok || p.Header.PacketType != qlog.PacketType1RTT || p.Tuple == "" {
		return
	}
	for _, f := range p.Frames {
		// The trace omits PADDING.
		switch f.Frame.(type) {
		case *qlog.AckFrame, *qlog.ConnectionCloseFrame:
			continue
		}
		c := r.server
		c.mu.Lock()
		if c.allowed.IsZero() {
			c.allowed = time.Now()
		}
		held := c.held
		c.held = nil
		c.mu.Unlock()
		if len(held) != 0 {
			if _, err := c.PacketConn.WriteTo(held, c.next); err != nil {
				r.t.Errorf("sending held path validation packet: %v", err)
			}
		}
		return
	}
}

func TestRebindingRequiresAckElicitingPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, data := workload(t, 2)
		n := newNetwork(30 * time.Millisecond)
		old, next := clientAddr(9000), clientAddr(9001)
		server := &ackElicitingRebind{
			PacketConn: packetConn{endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)},
			next:       net.UDPAddrFromAddrPort(next),
		}
		client := &rebindingConn{PacketConn: packetConn{endpoint(n, old, fastLink, fastLink)}}
		startNetwork(t, n)
		defer client.Close()
		startQServerWithConfig(t, server, serverTLS, data, &qgo.Config{
			Tracer: func(context.Context, bool, qgo.ConnectionID) qlogwriter.Trace { return rebindTrace{t, server} },
		})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var switched time.Time
		r := fetchM(ctx, client, clientTLS, func(loaded int) {
			// Switch well before the client needs to send flow control updates.
			if loaded >= len(data)/8 && switched.IsZero() {
				switched = time.Now()
				client.replaceSocket(packetConn{endpoint(n, next, fastLink, fastLink)})
			}
		}, nil)
		r.check(t, data)
		server.mu.Lock()
		allowed := server.allowed
		server.mu.Unlock()
		if switched.IsZero() || !allowed.After(switched) || !allowed.Before(r.end) {
			t.Fatalf("NAT changed at %v, eliciting packet arrived at %v, FIN at %v", switched, allowed, r.end)
		}
		t.Logf("server received an ack-eliciting packet %v after rebinding", allowed.Sub(switched))
	})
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
				client := &rebindingConn{PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}}
				startNetwork(t, n)
				defer client.Close()
				var probing, validated time.Time
				cfg := quic.Config{TLS: serverTLS, Random: rand.Reader, WallTime: time.Now(), AllowActiveMigration: true}
				startMServerWithConfig(t, packetConn{server}, cfg, data, func(e udp.ServerEvent) {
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
						client.replaceSocket(packetConn{endpoint(n, c.addr, fastLink, fastLink)})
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

func TestRebindingWhenPeerDisablesActiveMigration(t *testing.T) {
	for _, mode := range []string{"local socket change", "passive NAT rebinding"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientTLS, serverTLS, data := workload(t, 2)
				n := newNetwork(30 * time.Millisecond)
				server := endpoint(n, serverAddr, simnet.LinkSettings{BitsPerSecond: 10 * mbps}, fastLink)
				client := &rebindingConn{PacketConn: packetConn{endpoint(n, clientAddr(9000), fastLink, fastLink)}}
				startNetwork(t, n)
				defer client.Close()
				startMServer(t, packetConn{server}, serverTLS, data, nil)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()

				r := fetchM(ctx, client, clientTLS, func(loaded int) {
					if loaded >= len(data)/4 && !client.replaced {
						next := endpoint(n, clientAddr(9001), fastLink, fastLink)
						if mode == "passive NAT rebinding" {
							// The network sees a new source port. The client still sees its original binding.
							next.SetLocalAddr(client.LocalAddr())
						}
						client.replaceSocket(packetConn{next})
					}
				}, nil)
				if !client.replaced {
					t.Fatal("test did not trigger rebinding")
				}
				if mode == "passive NAT rebinding" {
					r.check(t, data)
					if client.writesAfterReplacement == 0 {
						t.Fatal("no packets sent after NAT rebinding")
					}
				} else if !errors.Is(r.err, udp.ErrActiveMigrationDisabled) || client.writesAfterReplacement != 0 {
					t.Fatalf("fetch error=%v, writes on replacement=%d", r.err, client.writesAfterReplacement)
				}
			})
		})
	}
}

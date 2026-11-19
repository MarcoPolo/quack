package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/marcopolo/simnet"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

type simPacketConn struct{ *simnet.SimConn }

func (c simPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.SimConn.ReadFrom(b)
	if errors.Is(err, simnet.ErrDeadlineExceeded) {
		err = os.ErrDeadlineExceeded
	}
	return n, addr, err
}

func TestFetchBeforeSocketClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientTLS, serverTLS, err := testutil.TLS()
		if err != nil {
			t.Fatal(err)
		}
		peer := netip.MustParseAddrPort("192.0.2.1:4433")
		network := &simnet.Simnet{LatencyFunc: simnet.StaticLatency(15 * time.Millisecond)}
		link := simnet.LinkSettings{BitsPerSecond: 1_000_000_000}
		links := simnet.NodeBiDiLinkSettings{Uplink: link, Downlink: link}
		server := simPacketConn{network.NewEndpoint(net.UDPAddrFromAddrPort(peer), links)}
		local := netip.MustParseAddrPort("192.0.2.2:9000")
		client := simPacketConn{network.NewEndpoint(net.UDPAddrFromAddrPort(local), links)}
		network.Start()
		defer network.Close()
		defer client.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		payload := []byte("response")
		files := fstest.MapFS{"file": &fstest.MapFile{Data: payload}}
		peerClose := make(chan *quic.PeerClose, 1)
		serverDone := make(chan error, 1)
		go func() {
			cfg := quic.Config{TLS: serverTLS, Random: rand.Reader}
			serverDone <- udp.ServeWithEvents(ctx, server, cfg, files, func(event udp.ServerEvent) {
				if event.State == quic.Draining && event.PeerClose != nil {
					select {
					case peerClose <- event.PeerClose:
					default:
					}
				}
			})
		}()
		defer func() {
			cancel()
			server.Close()
			if err := <-serverDone; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}()

		var body bytes.Buffer
		var finished time.Time
		request := udp.Request{Path: "/file", Destination: &body, Complete: func() error {
			finished = time.Now()
			return nil
		}}
		cfg := quic.Config{TLS: clientTLS, Random: rand.Reader}
		if err := fetchBeforeSocketClose(ctx, client, peer, cfg, []udp.Request{request}, udp.FetchOptions{}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body.Bytes(), payload) || finished.IsZero() {
			t.Fatalf("received %q without completion at %v", body.Bytes(), finished)
		}
		if elapsed := time.Since(finished); elapsed != 0 {
			t.Fatalf("fetch waited %v after completing the response", elapsed)
		}
		client.Close()
		select {
		case close := <-peerClose:
			if !close.Application || close.Code != 0 {
				t.Fatalf("unexpected peer close %+v", close)
			}
		case <-ctx.Done():
			t.Fatal("server did not receive the client's close")
		}
	})
}

func TestEarlyRequestPathLimit(t *testing.T) {
	short := "/" + strings.Repeat("a", 250)
	long := "/" + strings.Repeat("b", 2048)
	for _, test := range []struct {
		name             string
		paths            []string
		configured, want int
	}{
		{name: "short", paths: []string{short, short}, want: 1200},
		{name: "long", paths: []string{short, long}},
		{name: "explicit", paths: []string{short}, configured: 1452, want: 1452},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := earlyRequestPathLimit(test.configured, test.paths); got != test.want {
				t.Fatalf("send path ceiling = %d, want %d", got, test.want)
			}
		})
	}
}

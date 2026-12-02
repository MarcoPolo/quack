package udp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/fstest"
	"time"

	qgo "github.com/quic-go/quic-go"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestHTTP3FetchMany(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.NextProtos, serverTLS.NextProtos = []string{h3.ALPN}, []string{h3.ALPN, hq.ALPN}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sock := loopback(t)
	served := make(chan error, 1)
	payload := []byte("HTTP/3 file body")
	go func() {
		served <- udp.Serve(ctx, sock, quic.Config{TLS: serverTLS, Random: rand.Reader}, fstest.MapFS{
			"two words": {Data: payload},
		})
	}()
	peer := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	var one bytes.Buffer
	if err := udp.Fetch(ctx, loopback(t), peer, clientTLS, "/two%20words", &one, nil); err != nil || !bytes.Equal(one.Bytes(), payload) {
		t.Fatalf("Fetch body %q: %v", one.Bytes(), err)
	}
	bodies := make([]bytes.Buffer, 2*quic.MaxConcurrentStreams)
	requests := make([]udp.Request, len(bodies)+1)
	completed := 0
	requests[0] = udp.Request{Path: "/missing", Destination: io.Discard, Complete: func() error { return errors.New("completed a 404 response") }}
	for i := range bodies {
		requests[i+1] = udp.Request{Path: "/two%20words", Destination: &bodies[i], Complete: func() error { completed++; return nil }}
	}
	err = udp.FetchManyWithOptions(ctx, loopback(t), peer, quic.Config{TLS: clientTLS, Random: rand.Reader}, requests, nil, udp.FetchOptions{ReturnAfterClose: true})
	var status *h3.StatusError
	if !errors.As(err, &status) || status.Status != 404 || status.Path != "/missing" {
		t.Fatalf("expected 404, got %v", err)
	}
	if completed != len(bodies) {
		t.Fatalf("completed %d of %d responses", completed, len(bodies))
	}
	for i := range bodies {
		if !bytes.Equal(bodies[i].Bytes(), payload) {
			t.Fatalf("request %d got %q", i, bodies[i].Bytes())
		}
	}
	cancel()
	if err := <-served; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestHTTP3ApplicationClose(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.NextProtos, serverTLS.NextProtos = []string{h3.ALPN}, []string{h3.ALPN, hq.ALPN}
	for _, tt := range []struct {
		name string
		wire []byte
		code qgo.ApplicationErrorCode
	}{
		{"SETTINGS on request stream", []byte{4, 0}, 0x105},
		{"truncated HEADERS", []byte{1, 3, 0, 0}, 0x106},
		{"dynamic QPACK reference", []byte{1, 3, 0, 0, 0x80}, 0x200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			sock := loopback(t)
			served := make(chan error, 1)
			go func() {
				served <- udp.Serve(ctx, sock, quic.Config{TLS: serverTLS, Random: rand.Reader}, fstest.MapFS{})
			}()
			defer func() {
				cancel()
				if err := <-served; !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}()
			conn, err := qgo.DialAddr(ctx, sock.LocalAddr().String(), clientTLS, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write(tt.wire); err != nil {
				t.Fatal(err)
			}
			if err := stream.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-conn.Context().Done():
				var close *qgo.ApplicationError
				if err := context.Cause(conn.Context()); !errors.As(err, &close) || close.ErrorCode != tt.code {
					t.Fatal(fmt.Errorf("expected application close %#x: %w", tt.code, err))
				}
			}
		})
	}
}

func TestHTTP3ServeOneClose(t *testing.T) {
	t.Run("normal path", func(t *testing.T) {
		testHTTP3ServeOneClose(t, loopback(t))
	})
	t.Run("lost PMTU probes", func(t *testing.T) {
		server := &baseMTUSocket{PacketConn: loopback(t)}
		testHTTP3ServeOneClose(t, server)
		if server.dropped == 0 {
			t.Fatal("no PMTU probes were dropped")
		}
	})
}

type baseMTUSocket struct {
	net.PacketConn
	dropped int
}

func (s *baseMTUSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 1200 {
		s.dropped++
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, addr)
}

func testHTTP3ServeOneClose(t *testing.T, server net.PacketConn) {
	t.Helper()
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.NextProtos = []string{h3.ALPN}
	serverTLS.NextProtos = []string{h3.ALPN, hq.ALPN}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- udp.ServeOne(ctx, server, serverTLS, fstest.MapFS{"file": {Data: []byte("body")}}, nil)
	}()
	var body bytes.Buffer
	cfg := quic.Config{TLS: clientTLS, Random: rand.Reader}
	requests := []udp.Request{{Path: "/file", Destination: &body}}
	peer := server.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := udp.FetchManyWithOptions(ctx, loopback(t), peer, cfg, requests, nil, udp.FetchOptions{WaitForPeerClose: true}); err != nil {
		t.Fatal(err)
	}
	if body.String() != "body" {
		t.Fatalf("got %q", body.String())
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3CloseEvents(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.NextProtos = []string{h3.ALPN}
	for _, malformed := range []bool{false, true} {
		t.Run(fmt.Sprintf("malformed=%t", malformed), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			sock := loopback(t)
			closed := make(chan udp.ServerEvent, 4)
			done := make(chan error, 1)
			go func() {
				cfg := quic.Config{TLS: serverTLS, Random: rand.Reader}
				done <- udp.ServeHTTP3WithEvents(ctx, sock, cfg, func(h3.Request) h3.Reply {
					return h3.Reply{Status: 200}
				}, func(e udp.ServerEvent) {
					if e.State == quic.Closed {
						closed <- e
					}
				})
			}()
			defer func() {
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				if len(closed) != 0 {
					t.Error("reported an extra final close")
				}
			}()
			conn, err := qgo.DialAddr(ctx, sock.LocalAddr().String(), clientTLS, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			s, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if malformed {
				if _, err := s.Write([]byte{4, 0}); err != nil { // SETTINGS on request stream.
					t.Fatal(err)
				}
			} else {
				// HEADERS with a static-only QPACK block: GET, https, path /, and authority localhost.
				if _, err := s.Write(append([]byte{1, 16, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 9}, "localhost"...)); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if !malformed {
				s.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := io.Copy(io.Discard, s); err != nil {
					t.Fatal(err)
				}
				if err := conn.CloseWithError(0x123, "client done"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case e := <-closed:
				if e.ALPN != h3.ALPN || !e.Confirmed || e.Session.Resumed || e.EarlyDataAccepted ||
					e.Duration <= 0 || !e.PeerAddress.Addr().IsLoopback() || int(e.PeerAddress.Port()) != conn.LocalAddr().(*net.UDPAddr).Port {
					t.Fatalf("unexpected close event: %+v", e)
				}
				if malformed {
					if !e.LocallyClosed || e.LocalClose.Code != 0x105 || !e.LocalClose.Application ||
						e.LocalClose.Frame != 0 || e.LocalClose.Reason == "" || e.Streams != 0 {
						t.Fatalf("unexpected local close: %+v", e)
					}
				} else if e.LocallyClosed || e.PeerClose == nil || e.PeerClose.Code != 0x123 ||
					!e.PeerClose.Application || e.PeerClose.Frame != 0 || e.PeerClose.Reason != "client done" || e.Streams != 1 {
					t.Fatalf("unexpected peer close: %+v", e)
				}
			}
		})
	}
}

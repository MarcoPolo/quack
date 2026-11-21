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
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.NextProtos = []string{h3.ALPN}
	serverTLS.NextProtos = []string{h3.ALPN, hq.ALPN}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := loopback(t)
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

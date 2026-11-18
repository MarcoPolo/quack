package udp_test

import (
	"bufio"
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

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func loopback(t *testing.T) *net.UDPConn {
	t.Helper()
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestQuicGo(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	payload := testutil.Payload()
	t.Run("client", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		listener, err := qgo.ListenAddr("127.0.0.1:0", serverTLS, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		served := make(chan error, 1)
		go func() {
			c, e := listener.Accept(ctx)
			if e != nil {
				served <- e
				return
			}
			s, e := c.AcceptStream(ctx)
			if e != nil {
				served <- e
				return
			}
			line, e := bufio.NewReader(s).ReadString('\n')
			if e != nil {
				served <- e
				return
			}
			if line != "GET /file\r\n" {
				served <- io.ErrUnexpectedEOF
				return
			}
			if _, e = s.Write(payload); e == nil {
				e = s.Close()
			}
			served <- e
		}()
		var result bytes.Buffer
		if err := udp.Fetch(ctx, loopback(t), listener.Addr().(*net.UDPAddr).AddrPort(), clientTLS, "/file", &result, nil); err != nil {
			t.Fatal(err)
		}
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(result.Bytes(), payload) {
			t.Fatalf("received %d bytes", result.Len())
		}
	})
	t.Run("server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		sock := loopback(t)
		served := make(chan error, 1)
		go func() {
			served <- udp.Serve(ctx, sock, quic.Config{TLS: serverTLS, Random: rand.Reader}, fstest.MapFS{"file": &fstest.MapFile{Data: payload}})
		}()
		c, err := qgo.DialAddr(ctx, sock.LocalAddr().String(), clientTLS, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(s, "GET /file\r\n"); err != nil {
			t.Fatal(err)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		response, err := io.ReadAll(s)
		if err != nil {
			t.Fatalf("read %d bytes: %v", len(response), err)
		}
		if !bytes.Equal(response, payload) {
			t.Fatalf("received %d bytes", len(response))
		}
		if err := c.CloseWithError(0, ""); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-served; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestServeMultiplexing(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	sock := loopback(t)
	served := make(chan error, 1)
	payload := []byte("multiplexed response")
	go func() {
		served <- udp.Serve(ctx, sock, quic.Config{TLS: serverTLS, Random: rand.Reader}, fstest.MapFS{
			"file": &fstest.MapFile{Data: payload},
		})
	}()
	peer := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	clients := [2]*net.UDPConn{loopback(t), loopback(t)}
	fetched := make(chan error, len(clients))
	for i, client := range clients {
		go func() {
			count := 32
			if i == 0 {
				count = 2000
			}
			results := make([]bytes.Buffer, count)
			requests := make([]udp.Request, count)
			for j := range requests {
				requests[j] = udp.Request{Path: "/file", Destination: &results[j]}
			}
			err := udp.FetchMany(ctx, client, peer, quic.Config{TLS: clientTLS, Random: rand.Reader}, requests, nil)
			if err == nil {
				for j := range results {
					if !bytes.Equal(results[j].Bytes(), payload) {
						err = fmt.Errorf("client %d response %d differs from fixture", i, j)
						break
					}
				}
			}
			fetched <- err
		}()
	}
	for range clients {
		if err := <-fetched; err != nil {
			t.Error(err)
		}
	}
	cancel()
	if err := <-served; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

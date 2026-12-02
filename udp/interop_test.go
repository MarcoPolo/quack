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
	"strings"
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

func TestQuicGoStreamResets(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	const code = 0x145
	const payload = "complete response"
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
			serve := func() error {
				c, err := listener.Accept(ctx)
				if err != nil {
					return err
				}
				for range 2 {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return err
					}
					request, err := io.ReadAll(s)
					if err != nil {
						return err
					}
					switch string(request) {
					case "GET /reset\r\n":
						s.CancelWrite(code)
					case "GET /good\r\n":
						if _, err := io.WriteString(s, payload); err != nil {
							return err
						}
						if err := s.Close(); err != nil {
							return err
						}
					default:
						return fmt.Errorf("unexpected request %q", request)
					}
				}
				return nil
			}
			served <- serve()
		}()
		var result bytes.Buffer
		completed := 0
		requests := []udp.Request{
			{Path: "/reset", Destination: io.Discard, Complete: func() error { return errors.New("completed a reset response") }},
			{Path: "/good", Destination: &result, Complete: func() error { completed++; return nil }},
		}
		cfg := quic.Config{TLS: clientTLS, Random: rand.Reader}
		err = udp.FetchManyWithOptions(ctx, loopback(t), listener.Addr().(*net.UDPAddr).AddrPort(), cfg, requests, nil, udp.FetchOptions{ReturnAfterClose: true})
		if err == nil || !strings.Contains(err.Error(), `"/reset" reset by peer (application error 0x145)`) {
			t.Fatalf("fetch error = %v, want the reset response error", err)
		}
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if completed != 1 || result.String() != payload {
			t.Fatalf("other response = %q with %d completions", result.String(), completed)
		}
	})
	t.Run("server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		sock := loopback(t)
		served := make(chan error, 1)
		go func() {
			cfg := quic.Config{TLS: serverTLS, Random: rand.Reader}
			served <- udp.Serve(ctx, sock, cfg, fstest.MapFS{"good": &fstest.MapFile{Data: []byte(payload)}})
		}()
		c, err := qgo.DialAddr(ctx, sock.LocalAddr().String(), clientTLS, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		open := func(request string) *qgo.Stream {
			t.Helper()
			s, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			if err := s.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(s, request); err != nil {
				t.Fatal(err)
			}
			return s
		}
		reset := open("GET /")
		reset.CancelWrite(code)
		stopped := open("GET /good")
		stopped.CancelRead(code)
		// The responder must discard this incomplete request after STOP_SENDING.
		if err := stopped.Close(); err != nil {
			t.Fatal(err)
		}
		good := open("GET /good\r\n")
		if err := good.Close(); err != nil {
			t.Fatal(err)
		}
		var streamErr *qgo.StreamError
		if _, err := io.ReadAll(reset); !errors.As(err, &streamErr) || !streamErr.Remote || streamErr.ErrorCode != code {
			t.Fatalf("response to aborted request = %v, want peer reset with code %#x", err, code)
		}
		if body, err := io.ReadAll(good); err != nil || string(body) != payload {
			t.Fatalf("other response = (%q, %v)", body, err)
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

// quic-go uses this generator even for a zero-length client CID.
type testCIDLength int

func (length testCIDLength) ConnectionIDLen() int { return int(length) }

func (length testCIDLength) GenerateConnectionID() (qgo.ConnectionID, error) {
	var id [20]byte
	b := id[:length]
	_, err := rand.Read(b)
	return qgo.ConnectionIDFromBytes(b), err
}

func TestServerClientCIDLengths(t *testing.T) {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	sock := loopback(t)
	const payload = "response"
	served := make(chan error, 1)
	go func() {
		cfg := quic.Config{TLS: serverTLS, Random: rand.Reader}
		served <- udp.Serve(ctx, sock, cfg, fstest.MapFS{"file": {Data: []byte(payload)}})
	}()
	defer func() {
		cancel()
		if err := <-served; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	}()

	for length := range 21 {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			transport := &qgo.Transport{Conn: loopback(t), ConnectionIDGenerator: testCIDLength(length)}
			defer transport.Close()
			c, err := transport.Dial(ctx, sock.LocalAddr(), clientTLS, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseWithError(0, "")
			s, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(s, "GET /file\r\n"); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(s); err != nil || string(got) != payload {
				t.Fatalf("response %q, err=%v", got, err)
			}
		})
	}
}

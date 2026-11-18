// Command peer is a loopback hq-interop fixture backed by quic-go.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"

	"origin.cursor.com/marcopolo/m-quic/internal/tlsinterop"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected client or server")
	}
	if os.Getenv("TESTCASE") == "chacha20" {
		tlsinterop.ChaChaOnly()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cfg := &tls.Config{NextProtos: []string{"hq-interop"}}
	var err error
	switch os.Args[1] {
	case "client":
		err = client(ctx, cfg)
	case "server":
		err = server(ctx, cfg)
	default:
		log.Fatal("expected client or server")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func config() *quic.Config {
	cfg := &quic.Config{Allow0RTT: os.Getenv("TESTCASE") == "zerortt", Tracer: qlog.DefaultConnectionTracer}
	if os.Getenv("TESTCASE") == "v2" {
		cfg.Versions = []quic.Version{quic.Version2}
	}
	return cfg
}

func report(conn *quic.Conn) {
	state := conn.ConnectionState()
	log.Printf("TLS cipher=%#x resumed=%t early=%t version=%#x", state.TLS.CipherSuite, state.TLS.DidResume, state.Used0RTT, uint32(state.Version))
}

func client(ctx context.Context, cfg *tls.Config) error {
	targets := strings.Fields(os.Getenv("REQUESTS"))
	if len(targets) == 0 {
		return errors.New("REQUESTS is empty")
	}
	u, err := url.Parse(targets[0])
	if err != nil {
		return err
	}
	cfg.InsecureSkipVerify = true
	test := os.Getenv("TESTCASE")
	var conn *quic.Conn
	if test == "resumption" || test == "zerortt" {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		first, err := quic.DialAddr(ctx, u.Host, cfg, config())
		if err != nil {
			return err
		}
		err = download(ctx, first, targets[0])
		report(first)
		first.CloseWithError(0, "")
		if err != nil {
			return err
		}
		targets = targets[1:]
	}
	if test == "zerortt" {
		conn, err = quic.DialAddrEarly(ctx, u.Host, cfg, config())
	} else {
		conn, err = quic.DialAddr(ctx, u.Host, cfg, config())
	}
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	var group sync.WaitGroup
	results := make(chan error, len(targets))
	for _, target := range targets {
		group.Go(func() { results <- download(ctx, conn, target) })
	}
	group.Wait()
	close(results)
	var result error
	for err := range results {
		result = errors.Join(result, err)
	}
	if result == nil && os.Getenv("INTEROP_WAIT_CLOSE") == "1" {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-conn.Context().Done():
			err := context.Cause(conn.Context())
			var close *quic.ApplicationError
			if !errors.As(err, &close) || !close.Remote || close.ErrorCode != 0 {
				return fmt.Errorf("expected a clean peer close: %w", err)
			}
			log.Print("clean peer close")
		}
	}
	report(conn)
	state := conn.ConnectionState()
	if (test == "resumption" || test == "zerortt") && !state.TLS.DidResume {
		result = errors.Join(result, errors.New("session did not resume"))
	}
	if test == "zerortt" && !state.Used0RTT {
		result = errors.Join(result, errors.New("server did not accept 0-RTT"))
	}
	return result
}

func download(ctx context.Context, conn *quic.Conn, target string) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(s, "GET %s\r\n", u.Path); err != nil {
		return err
	}
	if err := s.Close(); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(os.Getenv("INTEROP_DOWNLOADS"), u.Path))
	if err != nil {
		return err
	}
	_, err = io.Copy(f, s)
	return errors.Join(err, f.Close())
}

func server(ctx context.Context, cfg *tls.Config) error {
	dir := os.Getenv("INTEROP_CERTS")
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "priv.key"))
	if err != nil {
		return err
	}
	cfg.Certificates = []tls.Certificate{cert}
	sock, err := net.ListenPacket("udp", os.Getenv("INTEROP_ADDR"))
	if err != nil {
		return err
	}
	defer sock.Close()
	transport := &quic.Transport{Conn: sock}
	defer transport.Close()
	if os.Getenv("TESTCASE") == "retry" {
		transport.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	l, err := transport.ListenEarly(cfg, config())
	if err != nil {
		return err
	}
	defer l.Close()
	root, err := os.OpenRoot(os.Getenv("INTEROP_WWW"))
	if err != nil {
		return err
	}
	defer root.Close()
	for {
		conn, err := l.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go serveConn(ctx, conn, root)
	}
}

func serveConn(ctx context.Context, conn *quic.Conn, root *os.Root) {
	go func() {
		select {
		case <-conn.HandshakeComplete():
			report(conn)
		case <-conn.Context().Done():
		}
	}()

	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			log.Print(err)
			return
		}
		go func() {
			if err := respond(s, root); err != nil {
				s.CancelWrite(1)
				log.Print(err)
			}
		}()
	}
}

func respond(s *quic.Stream, root *os.Root) error {
	b, err := io.ReadAll(io.LimitReader(s, 4096))
	if err != nil {
		return err
	}
	path, ok := strings.CutPrefix(strings.TrimSuffix(string(b), "\r\n"), "GET /")
	if !ok {
		return errors.New("invalid HQ request")
	}
	f, err := root.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(s, f); err != nil {
		return err
	}
	return s.Close()
}

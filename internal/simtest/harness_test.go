package simtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/marcopolo/simnet"
	qgo "github.com/quic-go/quic-go"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

const mib = 1 << 20
const mbps = 1_000_000

var serverAddr = netip.MustParseAddrPort("192.0.2.1:4433")

func clientAddr(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), port)
}

func newNetwork(rtt time.Duration) *simnet.Simnet {
	return &simnet.Simnet{LatencyFunc: simnet.StaticLatency(rtt / 2)}
}

func endpoint(n *simnet.Simnet, addr netip.AddrPort, up, down simnet.LinkSettings) *simnet.SimConn {
	return n.NewEndpoint(net.UDPAddrFromAddrPort(addr), simnet.NodeBiDiLinkSettings{Uplink: up, Downlink: down})
}

var fastLink = simnet.LinkSettings{BitsPerSecond: 1000 * mbps}

type packetConn struct{ *simnet.SimConn }

func (c packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.SimConn.ReadFrom(b)
	if errors.Is(err, simnet.ErrDeadlineExceeded) {
		err = os.ErrDeadlineExceeded
	}
	return n, addr, err
}

func startNetwork(t *testing.T, n *simnet.Simnet) {
	t.Helper()
	n.Start()
	t.Cleanup(n.Close)
}

func startMServer(t *testing.T, conn net.PacketConn, tlsConfig *tls.Config, data []byte, report func(udp.ServerEvent)) {
	t.Helper()
	startMServerWithConfig(t, conn, quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}, data, report)
}

func startMServerWithConfig(t *testing.T, conn net.PacketConn, cfg quic.Config, data []byte, report func(udp.ServerEvent)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		files := fstest.MapFS{"file": &fstest.MapFile{Data: data}}
		done <- udp.ServeWithEvents(ctx, conn, cfg, files, report)
	}()
	t.Cleanup(func() {
		cancel()
		conn.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			t.Errorf("m-quic server: %v", err)
		}
	})
}

type transfer struct {
	start, confirmed, first, end time.Time
	size                         int
	sum                          [sha256.Size]byte
	err                          error
}

func (r transfer) rate() float64 {
	return float64(8*r.size) / r.end.Sub(r.start).Seconds() / mbps
}

func (r transfer) check(t *testing.T, data []byte) {
	t.Helper()
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.size != len(data) || r.sum != sha256.Sum256(data) {
		t.Fatalf("download size %d (want %d), SHA-256 %x", r.size, len(data), r.sum)
	}
}

func (r transfer) log(t *testing.T) {
	t.Helper()
	t.Logf("confirmed in %v, first byte at %v, FIN at %v, goodput %.3f Mbit/s",
		r.confirmed.Sub(r.start), r.first.Sub(r.start), r.end.Sub(r.start), r.rate())
}

type download struct {
	result *transfer
	hash   hash.Hash
	onRead func(int)
}

func (w download) Write(p []byte) (int, error) {
	if w.result.first.IsZero() {
		w.result.first = time.Now()
	}
	n, err := w.hash.Write(p)
	w.result.size += n
	if w.onRead != nil {
		w.onRead(w.result.size)
	}
	return n, err
}

type handshake struct{ result *transfer }

func (h handshake) Begin(udp.Call) {}
func (h handshake) End(udp.Call)   {}
func (h handshake) Established()   { h.result.confirmed = time.Now() }

func fetchM(ctx context.Context, c net.PacketConn, tlsConfig *tls.Config, onRead func(int), report func(udp.ClientEvent)) transfer {
	r := transfer{start: time.Now()}
	w := download{result: &r, hash: sha256.New(), onRead: onRead}
	r.err = udp.FetchManyWithOptions(ctx, c, serverAddr, quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()},
		[]udp.Request{{Path: "/file", Destination: w, Complete: func() error {
			r.end = time.Now()
			return nil
		}}}, handshake{&r}, udp.FetchOptions{Report: report})
	w.hash.Sum(r.sum[:0])
	return r
}

func newQTransport(c net.PacketConn) *qgo.Transport {
	return &qgo.Transport{Conn: c, ConnectionIDLength: 12}
}

func startQServer(t *testing.T, c net.PacketConn, tlsConfig *tls.Config, data []byte) {
	t.Helper()
	startQServerWithConfig(t, c, tlsConfig, data, nil)
}

func startQServerWithConfig(t *testing.T, c net.PacketConn, tlsConfig *tls.Config, data []byte, cfg *qgo.Config) {
	t.Helper()
	tr := newQTransport(c)
	l, err := tr.Listen(tlsConfig, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				if err := serveQ(ctx, conn, data); err != nil && ctx.Err() == nil {
					t.Errorf("quic-go server: %v", err)
				}
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		l.Close()
		tr.Close()
		c.Close()
		<-done
	})
}

func serveQ(ctx context.Context, conn *qgo.Conn, data []byte) error {
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	line, err := bufio.NewReader(s).ReadString('\n')
	if err != nil {
		return err
	}
	if line != "GET /file\r\n" {
		return fmt.Errorf("unexpected request %q", line)
	}
	if _, err := io.Copy(s, bytes.NewReader(data)); err != nil {
		return err
	}
	return s.Close()
}

func fetchQ(ctx context.Context, c net.PacketConn, tlsConfig *tls.Config, onRead func(int)) (r transfer) {
	r.start = time.Now()
	tr := newQTransport(c)
	defer tr.Close()
	conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(serverAddr), tlsConfig, nil)
	if err != nil {
		r.err = err
		return
	}
	defer conn.CloseWithError(0, "")
	r.confirmed = time.Now()
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		r.err = err
		return
	}
	if deadline, ok := ctx.Deadline(); ok {
		s.SetDeadline(deadline)
	}
	if _, err = io.WriteString(s, "GET /file\r\n"); err == nil {
		err = s.Close()
	}
	if err != nil {
		r.err = err
		return
	}
	w := download{result: &r, hash: sha256.New(), onRead: onRead}
	_, r.err = io.Copy(w, s)
	r.end = time.Now()
	w.hash.Sum(r.sum[:0])
	return
}

func workload(t *testing.T, size int) (*tls.Config, *tls.Config, []byte) {
	t.Helper()
	client, server, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	return client, server, bytes.Repeat(testutil.Payload(), size)
}

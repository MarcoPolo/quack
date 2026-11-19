//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	qgo "github.com/quic-go/quic-go"

	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/benchworker"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

// quic-go v0.65.0's protocol.MaxPacketBufferSize. Its normal connection
// state exposes GSO, while PLPMTU is only available through qlog tracing.
const quicGoPayloadCeiling = 1452

func serve(ctx context.Context, impl string, sock *net.UDPConn, tlsConfig *tls.Config, report func(any) error) error {
	if impl == mQuic {
		return serveMQuic(ctx, sock, tlsConfig, report)
	}
	return serveQuicGo(ctx, sock, tlsConfig, report)
}

func serveMQuic(ctx context.Context, sock *net.UDPConn, tlsConfig *tls.Config, report func(any) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var reportErr error
	starts := make(map[string]cpuTime)
	conf := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now(), EnableSenderStats: true}
	err := udp.ServeWithEvents(ctx, sock, conf, syntheticFS{}, func(e udp.ServerEvent) {
		if reportErr != nil {
			return
		}
		if e.State == quic.Active {
			if _, seen := starts[e.ID]; !seen {
				start, err := processCPU()
				reportErr = err
				starts[e.ID] = start
			}
		} else if start, seen := starts[e.ID]; seen {
			delete(starts, e.ID)
			// quicly closes with transport NO_ERROR after its download.
			if e.Streams > 0 && e.PeerClose != nil && e.PeerClose.Code == 0 {
				sample := connectionSample{Impl: mQuic, Bytes: e.BytesServed, PLPMTU: e.PLPMTU,
					Sender: &senderSample{e.Sender, e.Recovery, e.SocketSend}}
				reportErr = reportServer(report, sock, start, sample, e.Socket.GSO, e.Socket.GRO, quic.DatagramSize)
			}
		}
		if reportErr != nil {
			cancel()
		}
	})
	if reportErr != nil {
		return reportErr
	}
	return err
}

type acceptedCPUKey struct{}

func serveQuicGo(ctx context.Context, sock *net.UDPConn, tlsConfig *tls.Config, report func(any) error) error {
	transport := &qgo.Transport{
		Conn: sock,
		ConnContext: func(ctx context.Context, _ *qgo.ClientInfo) (context.Context, error) {
			start, err := processCPU()
			if err != nil {
				return nil, err
			}
			return context.WithValue(ctx, acceptedCPUKey{}, start), nil
		},
	}
	defer transport.Close()
	listener, err := transport.Listen(tlsConfig, &qgo.Config{Versions: []qgo.Version{qgo.Version1}})
	if err != nil {
		return err
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		requestCtx, cancel := context.WithTimeout(ctx, timeout)
		size, err := respondQuicGo(requestCtx, conn)
		cancel()
		if err != nil {
			conn.CloseWithError(1, "benchmark response failed")
			if ctx.Err() == nil {
				log.Printf("connection from %s: %v", conn.RemoteAddr(), err)
			}
			continue
		}
		start := conn.Context().Value(acceptedCPUKey{}).(cpuTime)
		sample := connectionSample{Impl: quicGo, Bytes: uint64(size)}
		if err := reportServer(report, sock, start, sample, conn.ConnectionState().GSO, false, quicGoPayloadCeiling); err != nil {
			return err
		}
	}
}

func respondQuicGo(ctx context.Context, conn *qgo.Conn) (int64, error) {
	stream, request, err := benchworker.AcceptRequest(ctx, conn, requestMax)
	if err != nil {
		return 0, err
	}
	path, prefix := strings.CutPrefix(string(request), "GET /")
	name, suffix := strings.CutSuffix(path, "\r\n")
	if !prefix || !suffix {
		return 0, errors.New("invalid HQ request")
	}
	size, err := parseSize(name)
	if err != nil {
		return 0, err
	}
	for remaining := size; remaining > 0; {
		n, err := stream.Write(zeros[:min(int64(len(zeros)), remaining)])
		if err != nil {
			return 0, err
		}
		remaining -= int64(n)
	}
	if err := stream.Close(); err != nil {
		return 0, err
	}
	err = benchworker.WaitForPeerClose(ctx, conn)
	var close *qgo.TransportError
	if errors.As(err, &close) && close.Remote && close.ErrorCode == qgo.NoError {
		err = nil
	}
	return size, err
}

func reportServer(report func(any) error, sock *net.UDPConn, start cpuTime, sample connectionSample, gso, gro bool, ceiling int) error {
	end, err := processCPU()
	if err != nil {
		return err
	}
	socket, err := socketMetrics(sock, gso, gro, ceiling)
	if err != nil {
		return err
	}
	sample.Type, sample.cpuTime, sample.SocketSample = "connection", end.since(start), &socket
	return report(sample)
}

type download struct {
	bytes, size      int64
	start, handshake time.Time
	startCPU         cpuTime
	sample           clientSample
}

func (d *download) Write(p []byte) (int, error) {
	if int64(len(p)) > d.size-d.bytes {
		return 0, fmt.Errorf("response exceeds %d bytes", d.size)
	}
	d.bytes += int64(len(p))
	return len(p), nil
}

func (d *download) finish() error {
	wall := time.Since(d.start)
	end, err := processCPU()
	if err != nil {
		return err
	}
	if d.bytes != d.size {
		return fmt.Errorf("received %d bytes, want %d", d.bytes, d.size)
	}
	d.sample.Bytes = uint64(d.bytes)
	d.sample.WallNS = wall.Nanoseconds()
	handshake := d.handshake.Sub(d.start).Nanoseconds()
	d.sample.HandshakeNS = &handshake
	d.sample.GoodputGbps = float64(d.bytes) * 8 / float64(d.sample.WallNS)
	d.sample.cpuTime = end.since(d.startCPU)
	return nil
}

func (*download) Begin(udp.Call) {}
func (*download) End(udp.Call)   {}
func (d *download) Established() { d.handshake = time.Now() }

func runClient(ctx context.Context, impl, quiclyBin string, peer netip.AddrPort, size int64, runs int, mode string, report func(any) error) error {
	fetchRun := func(ctx context.Context) (clientSample, error) {
		return fetchQuicly(ctx, quiclyBin, peer, size, mode)
	}
	if impl != quicly {
		tlsConfig := &tls.Config{NextProtos: []string{hq.ALPN}, InsecureSkipVerify: true}
		fetchRun = func(ctx context.Context) (clientSample, error) {
			return fetch(ctx, impl, peer, size, tlsConfig)
		}
	}
	samples := make([]clientSample, 0, runs)
	start := time.Now()
	for i := 1; i <= runs; i++ {
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		sample, err := fetchRun(runCtx)
		cancel()
		if err != nil {
			var close *quic.PeerClose
			if errors.As(err, &close) {
				return fmt.Errorf("run %d (peer close code %#x, application=%t): %w", i, close.Code, close.Application, err)
			}
			return fmt.Errorf("run %d: %w", i, err)
		}
		sample.Run, sample.Mode = i, mode
		samples = append(samples, sample)
		if err := report(sample); err != nil {
			return err
		}
	}
	return report(summarize(samples, time.Since(start)))
}

func fetch(ctx context.Context, impl string, peer netip.AddrPort, size int64, tlsConfig *tls.Config) (clientSample, error) {
	local := netip.IPv6Unspecified()
	if peer.Addr().Is4() {
		local = netip.IPv4Unspecified()
	}
	sock, err := listenUDP(netip.AddrPortFrom(local, 0))
	if err != nil {
		return clientSample{}, err
	}
	defer sock.Close()
	d := &download{size: size, sample: clientSample{connectionSample: connectionSample{Type: "run", Impl: impl}}}
	path := "/" + strconv.FormatInt(size, 10)
	var gso, gro bool
	ceiling := quic.DatagramSize
	if impl == mQuic {
		conf := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now(), EnableSenderStats: true}
		requests := []udp.Request{{Path: path, Destination: d, Complete: d.finish}}
		options := udp.FetchOptions{ReturnAfterClose: true, Report: func(e udp.ClientEvent) {
			d.sample.PLPMTU = e.PLPMTU
			d.sample.Sender = &senderSample{e.Sender, e.Recovery, e.SocketSend}
			gso, gro = e.Socket.GSO, e.Socket.GRO
		}}
		if err := d.begin(); err != nil {
			return clientSample{}, err
		}
		err = udp.FetchManyWithOptions(ctx, sock, peer, conf, requests, d, options)
	} else {
		ceiling = quicGoPayloadCeiling
		gso, err = fetchQuicGo(ctx, sock, peer, tlsConfig, path, d)
	}
	if err != nil {
		return clientSample{}, err
	}
	socket, err := socketMetrics(sock, gso, gro, ceiling)
	d.sample.SocketSample = &socket
	return d.sample, err
}

func (d *download) begin() error {
	var err error
	d.startCPU, err = processCPU()
	d.start = time.Now()
	return err
}

func fetchQuicGo(ctx context.Context, sock *net.UDPConn, peer netip.AddrPort, cfg *tls.Config, path string, d *download) (bool, error) {
	transport := &qgo.Transport{Conn: sock}
	defer transport.Close()
	conf := &qgo.Config{Versions: []qgo.Version{qgo.Version1}}
	addr := net.UDPAddrFromAddrPort(peer)
	request := "GET " + path + "\r\n"
	if err := d.begin(); err != nil {
		return false, err
	}
	conn, err := transport.Dial(ctx, addr, cfg, conf)
	if err != nil {
		return false, err
	}
	d.Established()
	stream, err := benchworker.OpenRequest(ctx, conn, request, nil)
	if err == nil {
		_, err = io.Copy(d, stream)
	}
	if err == nil {
		err = d.finish()
	}
	if err != nil {
		conn.CloseWithError(1, "benchmark download failed")
		return false, err
	}
	conn.CloseWithError(0, "")
	return conn.ConnectionState().GSO, nil
}

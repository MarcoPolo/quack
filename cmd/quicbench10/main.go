//go:build linux

// Command quicbench10 runs one hq-interop benchmark endpoint on Linux.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	qgo "github.com/quic-go/quic-go"
	"golang.org/x/sys/unix"

	"origin.cursor.com/marcopolo/m-quic/internal/callgrind"
	"origin.cursor.com/marcopolo/m-quic/internal/perfcount"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

const (
	size       = 10 * 1024 * 1024
	payloadCap = 1452
	request    = "GET /file\r\n"
	dumpStats  = 0x43540000
)

type measurement struct {
	start, end time.Time
	profile    bool
}

func (m *measurement) begin() {
	if m.profile {
		callgrind.Request(dumpStats)
	}
	m.start = time.Now()
}

func (m *measurement) finish() {
	m.end = time.Now()
	if m.profile {
		callgrind.Request(dumpStats)
	}
}

type sink struct {
	measurement *measurement
	hash        hash.Hash
	bytes       int
}

func (s *sink) Write(p []byte) (int, error) {
	s.bytes += len(p)
	if s.bytes > size {
		return 0, errors.New("response exceeds fixture size")
	}
	if s.bytes == size && s.measurement.end.IsZero() {
		s.measurement.finish()
	}
	if s.hash != nil {
		s.hash.Write(p)
	}
	return len(p), nil
}

// measuredFS marks the server window at the start of the request's file read.
type measuredFS struct {
	fs.FS
	measurement *measurement
}

func (f measuredFS) ReadFile(name string) ([]byte, error) {
	f.measurement.begin()
	return fs.ReadFile(f.FS, name)
}

type observer struct {
	onEstablished func()
	packets       *packetSizes
}

func (*observer) Begin(udp.Call) {}
func (*observer) End(udp.Call)   {}
func (o *observer) Established() {
	if o.onEstablished != nil {
		o.onEstablished()
	}
}
func (o *observer) ObserveSend(batch []quic.Datagram) {
	if o.packets != nil {
		for _, d := range batch {
			o.packets.count(len(d.Data), 0)
		}
	}
}

type packetSizes struct {
	mu                sync.Mutex
	counts            [payloadCap + 1]int
	max, gsoDatagrams int
}

func (p *packetSizes) count(bytes, segment int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if segment > 0 {
		full := bytes / segment
		p.gsoDatagrams += full
		p.add(segment, full)
		bytes %= segment
		if bytes > 0 {
			p.gsoDatagrams++
		}
	}
	p.add(bytes, 1)
}

func (p *packetSizes) add(size, count int) {
	if size > 0 && count > 0 {
		p.max = max(p.max, size)
		if size < len(p.counts) {
			p.counts[size] += count
		}
	}
}

func (p *packetSizes) typical() int {
	var mode int
	for size, count := range p.counts {
		if count > p.counts[mode] {
			mode = size
		}
	}
	return mode
}

// Embed UDPConn to preserve quic-go's batched receive and GSO socket path.
// The wrapper is used only in separate diagnostic runs.
type observedConn struct {
	*net.UDPConn
	packets *packetSizes
}

func (c observedConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	n, oobn, err := c.UDPConn.WriteMsgUDP(b, oob, addr)
	if err == nil {
		var segment int
		for len(oob) > 0 {
			header, data, remaining, err := unix.ParseOneSocketControlMessage(oob)
			if err != nil {
				return n, oobn, err
			}
			if header.Level == unix.SOL_UDP && header.Type == unix.UDP_SEGMENT {
				segment = int(binary.NativeEndian.Uint16(data))
			}
			oob = remaining
		}
		c.packets.count(n, segment)
	}
	return n, oobn, err
}

func (c observedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.UDPConn.WriteTo(b, addr)
	if err == nil {
		c.packets.count(n, 0)
	}
	return n, err
}

func runQuicGo(ctx context.Context, sock net.PacketConn, cfg *tls.Config, server bool, peer, dir string, body *sink, m *measurement) error {
	t := &qgo.Transport{Conn: sock}
	defer t.Close()
	conf := &qgo.Config{Versions: []qgo.Version{qgo.Version1}}
	if !server {
		addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(peer))
		conn, err := t.Dial(ctx, addr, cfg, conf)
		if err != nil {
			return err
		}
		defer conn.CloseWithError(0, "")
		s, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok {
			s.SetDeadline(deadline)
		}
		m.begin()
		if _, err = io.WriteString(s, request); err != nil {
			return err
		}
		if err = s.Close(); err != nil {
			return err
		}
		_, err = io.Copy(body, s)
		return err
	}
	listener, err := t.Listen(cfg, conf)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println(sock.LocalAddr())
	conn, err := listener.Accept(ctx)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		s.SetDeadline(deadline)
	}
	b, err := io.ReadAll(io.LimitReader(s, int64(len(request)+1)))
	if err != nil {
		return err
	}
	if string(b) != request {
		return fmt.Errorf("unexpected HQ request %q", b)
	}
	m.begin()
	f, err := os.Open(filepath.Join(dir, "file"))
	if err != nil {
		return err
	}
	defer f.Close()
	if n, err := io.Copy(s, f); err != nil || n != size {
		return fmt.Errorf("sent %d bytes: %v", n, err)
	}
	if err := s.Close(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.Context().Done():
		var close *qgo.ApplicationError
		err := context.Cause(conn.Context())
		if !errors.As(err, &close) || !close.Remote || close.ErrorCode != 0 {
			return fmt.Errorf("expected clean peer close: %w", err)
		}
	}
	m.finish()
	return nil
}

func runMQuic(ctx context.Context, sock *net.UDPConn, cfg *tls.Config, server bool, peer, dir string, body *sink, m *measurement, packets *packetSizes) error {
	conf := quic.Config{TLS: cfg, Random: rand.Reader, WallTime: time.Now(), MaxUDPPayloadSize: payloadCap, MaxStreamBytes: size}
	obs := &observer{packets: packets}
	if server {
		fmt.Println(sock.LocalAddr())
		err := udp.ServeOneWithConfig(ctx, sock, conf, measuredFS{os.DirFS(dir), m}, obs, nil)
		m.finish()
		return err
	}
	// On a fresh connection Established runs immediately before the driver
	// writes the first HQ request to the stream.
	obs.onEstablished = m.begin
	return udp.FetchMany(ctx, sock, netip.MustParseAddrPort(peer), conf, []udp.Request{{Path: "/file", Destination: body}}, obs)
}

func worker(impl string, server bool, peer, dir string, verify, diagnostic, profile bool) error {
	clientTLS, serverTLS, err := testutil.TLS()
	if err != nil {
		return err
	}
	cfg := clientTLS
	if server {
		cfg = serverTLS
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	m := &measurement{profile: profile}
	body := &sink{measurement: m}
	if verify {
		body.hash = sha256.New()
	}
	var packets *packetSizes
	if diagnostic {
		packets = &packetSizes{}
	}
	var before, after runtime.MemStats
	// Profile workers omit allocator snapshots, which stop the Go world.
	if !profile {
		runtime.ReadMemStats(&before)
	}
	start := time.Now()
	switch impl {
	case "m-quic":
		err = runMQuic(ctx, sock, cfg, server, peer, dir, body, m, packets)
	case "quic-go":
		var conn net.PacketConn = sock
		if diagnostic {
			conn = observedConn{sock, packets}
		}
		err = runQuicGo(ctx, conn, cfg, server, peer, dir, body, m)
	default:
		return fmt.Errorf("unknown implementation %q", impl)
	}
	if err != nil {
		return err
	}
	if m.start.IsZero() || m.end.IsZero() || (!server && body.bytes != size) {
		return fmt.Errorf("incomplete transfer: %d bytes", body.bytes)
	}
	if !profile {
		runtime.ReadMemStats(&after)
	}
	result := map[string]any{
		"bytes": body.bytes, "wall_ns": m.end.Sub(start).Nanoseconds(),
		"transfer_ns": m.end.Sub(m.start).Nanoseconds(),
		"mallocs":     after.Mallocs - before.Mallocs, "allocated_bytes": after.TotalAlloc - before.TotalAlloc,
	}
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return err
	}
	result["cpu_ns"] = usage.Utime.Nano() + usage.Stime.Nano()
	if body.hash != nil {
		result["sha256"] = fmt.Sprintf("%x", body.hash.Sum(nil))
	}
	if packets != nil {
		result["udp_max"], result["udp_mode"], result["gso_datagrams"] = packets.max, packets.typical(), packets.gsoDatagrams
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	impl := flag.String("impl", "", "m-quic or quic-go")
	server := flag.Bool("server", false, "serve one transfer")
	peer := flag.String("peer", "", "server UDP address")
	dir := flag.String("dir", "", "fixture directory")
	verify := flag.Bool("verify", false, "hash the received body")
	diagnostic := flag.Bool("packets", false, "collect UDP payload diagnostics")
	profile := flag.Bool("profile", false, "write Callgrind phase dumps")
	pmu := flag.Bool("check-pmu", false, "probe the hardware instruction counter")
	flag.Parse()
	if *pmu {
		counter, err := perfcount.Open()
		if err != nil {
			fmt.Printf("hardware PMU probe: %v\n", err)
		} else {
			counter.Close()
			fmt.Println("hardware PMU probe: available")
		}
		return
	}
	if *profile && !callgrind.Supported {
		log.Fatal("Callgrind markers require amd64")
	}
	if err := worker(*impl, *server, *peer, *dir, *verify, *diagnostic, *profile); err != nil {
		log.Fatal(err)
	}
}

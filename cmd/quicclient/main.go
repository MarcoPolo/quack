package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/tlsinterop"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func main() {
	http3 := flag.Bool("h3", false, "use HTTP/3 instead of hq-interop")
	output := flag.String("out", "-", "output file, or - for stdout")
	outDir := flag.String("out-dir", "", "write responses under this directory using their URL paths")
	smallWindow := flag.Bool("small-window", false, "start with 64 KiB connection and 32 KiB stream receive windows")
	root := flag.String("ca", "", "PEM certificate authority file")
	insecure := flag.Bool("insecure", false, "skip certificate verification")
	waitClose := flag.Bool("wait-close", false, "wait for a clean server close after the final response")
	updateKeys := flag.Bool("key-update", false, "update QUIC packet keys during the transfer")
	timeout := flag.Duration("timeout", 30*time.Second, "transfer deadline")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: quicclient [options] https://host[:port]/file [more URLs at the same origin]")
		flag.PrintDefaults()
	}
	multiconnect := flag.Bool("multiconnect", false, "fetch each URL sequentially on a separate connection")
	session := flag.String("session", "", "use two connections with resumption or zerortt")
	chacha := flag.Bool("chacha20", false, "offer only ChaCha20 for TLS 1.3")
	trace := flag.Bool("trace", false, "log interop connection state")
	v2 := flag.Bool("v2", false, "offer compatible negotiation from QUIC v1 to v2")
	startV2 := flag.Bool("start-v2", false, "start directly with QUIC v2")
	maxPayload := flag.Int("max-udp-payload", 0, "maximum UDP payload in bytes (default 1452)")
	pathPayload := flag.Int("path-udp-payload", 0, "override the route UDP payload ceiling in bytes")
	flag.Parse()
	transport := quic.Config{EnableVersion2: *v2 || *startV2, StartVersion2: *startV2, MaxUDPPayloadSize: *maxPayload, PathUDPPayloadLimit: *pathPayload}
	options := udp.FetchOptions{UpdateKeys: *updateKeys, WaitForPeerClose: *waitClose}
	if *trace {
		options.Report = func(e udp.ClientEvent) {
			log.Printf("connection id=%x confirmed=%t resumed=%t early=%t cipher=%#x version=%#x streams=%d retry=%t key-update-initiated=%t key-update=%t plpmtu=%d",
				e.ID, e.Confirmed, e.Session.Resumed, e.Session.EarlyData, e.Session.CipherSuite, e.Version, e.Streams, e.Retry, e.KeyUpdateInitiated, e.KeyUpdateConfirmed, e.PLPMTU)
		}
	}
	if *chacha {
		tlsinterop.ChaChaOnly()
	}
	if flag.NArg() == 0 || *outDir == "" && flag.NArg() != 1 || *outDir != "" && *output != "-" {
		flag.Usage()
		os.Exit(2)
	}
	alpn := hq.ALPN
	if *http3 {
		alpn = h3.ALPN
	}
	if err := fetch(flag.Args(), alpn, *output, *outDir, *root, *insecure, *smallWindow, *multiconnect, *session, *timeout, transport, options); err != nil {
		log.Fatal(err)
	}
}
func targetURL(target string) (*url.URL, string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, "", err
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.Path == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", fmt.Errorf("expected an https URL with a hostname and path")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u, net.JoinHostPort(u.Hostname(), port), nil
}

type outputFile struct {
	root *os.Root
	name string
	file *os.File
}

func (f *outputFile) open() error {
	if f.file != nil {
		return nil
	}
	if err := f.root.MkdirAll(path.Dir(f.name), 0755); err != nil {
		return err
	}
	file, err := f.root.Create(f.name)
	f.file = file
	return err
}

func (f *outputFile) Write(p []byte) (int, error) {
	if err := f.open(); err != nil {
		return 0, err
	}
	return f.file.Write(p)
}

func (f *outputFile) close() error {
	if f.file == nil {
		return nil
	}
	err := f.file.Close()
	f.file = nil
	return err
}

func (f *outputFile) finish() error {
	if err := f.open(); err != nil {
		return err
	}
	return f.close()
}

func fetch(targets []string, alpn, output, outDir, root string, insecure, smallWindow, multiconnect bool, session string, timeout time.Duration, transport quic.Config, options udp.FetchOptions) error {
	u, authority, err := targetURL(targets[0])
	if err != nil {
		return err
	}
	paths := make([]string, len(targets))
	requestPaths := make([]string, len(targets))
	for i, target := range targets {
		v, other, err := targetURL(target)
		if err != nil {
			return err
		}
		if !strings.EqualFold(authority, other) {
			return fmt.Errorf("all URLs must use the same origin")
		}
		paths[i], requestPaths[i] = v.Path, v.Path
		if alpn == h3.ALPN {
			requestPaths[i] = v.RequestURI()
		}
	}
	peer, err := net.ResolveUDPAddr("udp", authority)
	if err != nil {
		return err
	}
	cfg := &tls.Config{ServerName: u.Hostname(), NextProtos: []string{alpn}, InsecureSkipVerify: insecure}
	keyLog, err := tlsinterop.KeyLog()
	if err != nil {
		return err
	}
	if keyLog != nil {
		defer keyLog.Close()
		cfg.KeyLogWriter = keyLog
	}
	if root != "" {
		pem, err := os.ReadFile(root)
		if err != nil {
			return err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no certificates in %s", root)
		}
	}
	network := "udp6"
	addr := peer.AddrPort()
	var local netip.Addr
	if addr.Addr().Unmap().Is4() {
		network = "udp4"
		local = netip.IPv4Unspecified()
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	} else {
		local = netip.IPv6Unspecified()
	}
	localAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	if multiconnect && session != "" {
		return fmt.Errorf("multiconnect and session are mutually exclusive")
	}
	var dir *os.Root
	if outDir != "" {
		dir, err = os.OpenRoot(outDir)
		if err != nil {
			return err
		}
		defer dir.Close()
	}
	requests := make([]udp.Request, len(paths))
	seen := make(map[string]bool, len(paths))
	for i, p := range paths {
		var dst io.Writer = os.Stdout
		var complete func() error
		if dir != nil {
			name := strings.TrimPrefix(p, "/")
			if !fs.ValidPath(name) || name == "." || seen[name] {
				return fmt.Errorf("invalid or duplicate output path %q", name)
			}
			seen[name] = true
			f := &outputFile{root: dir, name: name}
			defer f.close()
			dst, complete = f, f.finish
		} else if output != "-" {
			f, err := os.Create(output)
			if err != nil {
				return err
			}
			defer f.Close()
			dst = f
		}
		requests[i] = udp.Request{Path: requestPaths[i], Destination: dst, Complete: complete}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	transport.TLS, transport.Random, transport.WallTime = cfg, rand.Reader, time.Now()
	if smallWindow {
		transport.InitialMaxData = 64 << 10
		transport.InitialMaxStreamData = 32 << 10
	}
	if multiconnect {
		for i := range requests {
			sock, err := net.ListenUDP(network, localAddr)
			if err != nil {
				return err
			}
			err = fetchBeforeSocketClose(ctx, sock, addr, transport, requests[i:i+1], options)
			sock.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	sock, err := net.ListenUDP(network, localAddr)
	if err != nil {
		return err
	}
	defer sock.Close()
	if alpn == h3.ALPN {
		options.Authority = u.Host
	}
	if session != "" {
		if (session != "resumption" && session != "zerortt") || len(requests) < 2 {
			return fmt.Errorf("session scenarios require resumption or zerortt and at least two URLs")
		}
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		transport.EnableSessions = true
		transport.AllowEarlyData = session == "zerortt"
		if transport.AllowEarlyData {
			transport.StreamSlots = 40
			transport.PathUDPPayloadLimit = earlyRequestPathLimit(transport.PathUDPPayloadLimit, paths)
		}
		if err := udp.FetchManyWithOptions(ctx, sock, addr, transport, requests[:1], nil, udp.FetchOptions{Report: options.Report, Authority: options.Authority}); err != nil {
			return err
		}
		requests = requests[1:]
		options.RequireResumption = true
		options.RequireEarlyData = transport.AllowEarlyData
	}
	return fetchBeforeSocketClose(ctx, sock, addr, transport, requests, options)
}

func fetchBeforeSocketClose(ctx context.Context, sock net.PacketConn, addr netip.AddrPort, transport quic.Config, requests []udp.Request, options udp.FetchOptions) error {
	// The caller closes this socket after the fetch, so late packets cannot
	// elicit a response. Don't spend three PTOs waiting after sending CLOSE.
	options.ReturnAfterClose = true
	return udp.FetchManyWithOptions(ctx, sock, addr, transport, requests, nil, options)
}

// Small HQ requests fit in a base datagram. A larger send MTU cannot make
// these request packets smaller, and discovery would add padded 1-RTT traffic
// to both short connections. The receive limit remains independent.
func earlyRequestPathLimit(configured int, paths []string) int {
	if configured != 0 {
		return configured
	}
	for _, path := range paths {
		if len(path) > 1024 {
			return 0
		}
	}
	return 1200
}

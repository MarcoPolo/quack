// Command h3web serves quack over HTTP/3 and HTTPS, with optional
// static files, a read-only Git repository, and ACME certificate management.
//
// The local demo listens on TCP and UDP :4433 with a self-signed certificate.
// In production use -addr :443, -domain quic.marcopolo.io,quack.marcopolo.io,
// -cache for ACME storage, and -git for the bare repo. With -domain, TCP :80
// handles redirects and HTTP-01 challenges. The self-signed certificate is
// available immediately while Let's Encrypt issues certificates in the background.
//
// Alt-Svc advertises HTTP/3 on the shared HTTPS port. Use curl --http3 or
// --http3-only to test it, or git clone https://github.com/MarcoPolo/quack
// to fetch the published repository.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"quack.marcopolo.io/h3"
	"quack.marcopolo.io/quic"
	"quack.marcopolo.io/udp"
)

type options struct {
	addr, httpAddr, cert, key, domain, cache, dir, git, ticketKeys, resetKey, goRepo string
}

func main() {
	var opt options
	flag.StringVar(&opt.addr, "addr", ":4433", "UDP HTTP/3 and TCP HTTPS listen address")
	flag.StringVar(&opt.httpAddr, "http", "", "HTTP redirect and ACME listener (default :80 with -domain, off otherwise)")
	flag.StringVar(&opt.cert, "cert", "", "PEM certificate file")
	flag.StringVar(&opt.key, "key", "", "PEM private key file")
	flag.StringVar(&opt.domain, "domain", "", "comma-separated public domains for ACME (first is the default redirect host)")
	flag.StringVar(&opt.cache, "cache", "./acme-cache", "ACME certificate cache directory")
	flag.StringVar(&opt.dir, "dir", "", "directory of static files")
	flag.StringVar(&opt.git, "git", "", "bare Git repo to serve at /quack.git/")
	flag.StringVar(&opt.goRepo, "go-repo", defaultGoRepo, "HTTPS repository URL for Go vanity metadata")
	flag.StringVar(&opt.ticketKeys, "ticket-keys", "", "HTTP/3 session ticket key file (empty keeps keys in memory)")
	flag.StringVar(&opt.resetKey, "reset-key", "", "QUIC stateless reset key file (defaults to <ticket-keys>.reset)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opt); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, opt options) error {
	goRepo, err := parseGoRepo(opt.goRepo)
	if err != nil {
		return err
	}
	domains := publicDomains(opt.domain)
	if opt.httpAddr == "" && len(domains) > 0 {
		opt.httpAddr = ":80"
	}
	app := site{domains: domains, goRepo: goRepo}
	for _, item := range []struct {
		dir  string
		root **os.Root
	}{{opt.dir, &app.static}, {opt.git, &app.git}} {
		if item.dir != "" {
			root, err := os.OpenRoot(item.dir)
			if err != nil {
				return err
			}
			defer root.Close()
			*item.root = root
		}
	}
	tcp, err := net.Listen("tcp", opt.addr)
	if err != nil {
		return err
	}
	defer tcp.Close()
	_, app.port, _ = net.SplitHostPort(tcp.Addr().String())
	host, _, _ := net.SplitHostPort(opt.addr)
	sock, err := net.ListenPacket("udp", net.JoinHostPort(host, app.port))
	if err != nil {
		return err
	}
	defer sock.Close()

	tlsConfig, manager, err := certificates(opt, domains)
	if err != nil {
		return err
	}
	https := &http.Server{
		Handler:                      app,
		TLSConfig:                    tlsConfig.Clone(),
		ReadHeaderTimeout:            10 * time.Second,
		DisableGeneralOptionsHandler: true,
	}
	h3TLS := tlsConfig.Clone()
	keys, err := configureTicketKeys(h3TLS, opt.ticketKeys)
	if err != nil {
		return err
	}
	resetKey, err := opt.loadResetKey()
	if err != nil {
		return err
	}
	var plain *http.Server
	var plainListener net.Listener
	if opt.httpAddr != "" {
		plainListener, err = net.Listen("tcp", opt.httpAddr)
		if err != nil {
			return err
		}
		defer plainListener.Close()
		var handler http.Handler = http.HandlerFunc(app.redirect)
		if manager != nil {
			handler = manager.HTTPHandler(handler)
		}
		plain = &http.Server{Handler: logHTTP(handler), ReadHeaderTimeout: 10 * time.Second}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if opt.ticketKeys != "" {
		go refreshTicketKeys(ctx, keys, opt.ticketKeys)
	}
	if manager != nil {
		for _, domain := range domains {
			go refreshCertificate(ctx, manager, domain)
		}
	}
	errs := make(chan error, 3)
	udpDone := make(chan struct{})
	log.Printf("Serving HTTPS on %s and HTTP/3 on %s", tcp.Addr(), sock.LocalAddr())
	go func() { errs <- https.ServeTLS(tcp, "", "") }()
	go func() {
		defer close(udpDone)
		errs <- serveHTTP3(ctx, sock, h3TLS, app, resetKey)
	}()
	if plain != nil {
		log.Printf("Serving HTTP on %s", plainListener.Addr())
		go func() { errs <- plain.Serve(plainListener) }()
	}

	select {
	case err = <-errs:
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if plain != nil {
		defer plain.Close()
		plain.Shutdown(shutdown)
	}
	defer https.Close()
	https.Shutdown(shutdown)
	// The UDP listener is owned by run. Wait for its handler to stop using the roots.
	sock.Close()
	<-udpDone
	return err
}

func parseGoRepo(value string) (string, error) {
	repo := strings.TrimRight(value, "/")
	u, err := url.Parse(repo)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(repo, "?#") || strings.IndexFunc(repo, unicode.IsSpace) >= 0 {
		return "", errors.New("-go-repo must be an HTTPS repository URL without credentials, a query, or a fragment")
	}
	return repo, nil
}

func publicDomains(value string) []string {
	var domains []string
	for part := range strings.SplitSeq(value, ",") {
		domain := normalizeDomain(strings.TrimSpace(part))
		if domain != "" && !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	return domains
}

func normalizeDomain(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func serveHTTP3(ctx context.Context, sock net.PacketConn, tlsConfig *tls.Config, app site, resetKey [32]byte) error {
	cfg := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now(), EnableSessions: true, AllowEarlyData: true, StatelessResetKey: resetKey}
	return udp.ServeHTTP3WithEvents(ctx, sock, cfg, func(req h3.Request) h3.Reply {
		target, _ := url.ParseRequestURI(req.Path)
		return app.reply(req.Method, target, req.Authority, "HTTP/3", req.RemoteAddr.String(), req.EarlyData)
	}, func(event udp.ServerEvent) {
		if event.State == quic.Closed {
			log.Print(quicCloseLine(event))
		}
	})
}

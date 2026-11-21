package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/tlsinterop"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func main() {
	addr := flag.String("addr", ":4433", "UDP listen address")
	certPath := flag.String("cert", "cert.pem", "PEM certificate file")
	keyPath := flag.String("key", "key.pem", "PEM private key file")
	rootPath := flag.String("root", ".", "directory to serve")
	once := flag.Bool("once", false, "exit after one connection")
	retry := flag.Bool("retry", false, "validate the source address with QUIC Retry")
	sessions := flag.Bool("sessions", false, "issue TLS session tickets")
	early := flag.Bool("early-data", false, "accept 0-RTT hq requests with single-use tickets")
	trace := flag.Bool("trace", false, "log interop connection state")
	chacha := flag.Bool("chacha20", false, "offer only ChaCha20 for TLS 1.3")
	v2 := flag.Bool("v2", false, "enable QUIC v2 and prefer it in compatible negotiation")
	maxPayload := flag.Int("max-udp-payload", 0, "maximum UDP payload in bytes (default 1452)")
	pathPayload := flag.Int("path-udp-payload", 0, "override the route UDP payload ceiling in bytes")
	flag.Parse()
	if *chacha {
		tlsinterop.ChaChaOnly()
	}
	cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		log.Fatal(err)
	}
	root, err := os.OpenRoot(*rootPath)
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	a, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	sock, err := net.ListenUDP("udp", a)
	if err != nil {
		log.Fatal(err)
	}
	defer sock.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{h3.ALPN, hq.ALPN}}
	if *sessions || *early {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			log.Fatal(err)
		}
		cfg.SetSessionTicketKeys([][32]byte{key})
	}
	keyLog, err := tlsinterop.KeyLog()
	if err != nil {
		log.Fatal(err)
	}
	if keyLog != nil {
		defer keyLog.Close()
		cfg.KeyLogWriter = keyLog
	}
	log.Printf("serving hq-interop on %s", sock.LocalAddr())
	var report func(udp.ServerEvent)
	if *trace {
		report = func(e udp.ServerEvent) {
			log.Printf("connection id=%x confirmed=%t resumed=%t early=%t cipher=%#x version=%#x streams=%d retry=%t key-update=%t state=%d plpmtu=%d",
				e.ID, e.Confirmed, e.Session.Resumed, e.Session.EarlyData, e.Session.CipherSuite, e.Version, e.Streams, e.Retry, e.KeyUpdated, e.State, e.PLPMTU)
			if e.PeerClose != nil {
				log.Printf("peer close code=%#x application=%t reason=%q", e.PeerClose.Code, e.PeerClose.Application, e.PeerClose.Reason)
			}
		}
	}
	transport := quic.Config{TLS: cfg, EnableVersion2: *v2, RequireRetry: *retry, EnableSessions: *sessions || *early,
		AllowEarlyData: *early, Random: rand.Reader, WallTime: time.Now(), MaxUDPPayloadSize: *maxPayload, PathUDPPayloadLimit: *pathPayload}
	if *early {
		transport.StreamSlots = 40
	}
	if *once {
		err = udp.ServeOneWithConfig(ctx, sock, transport, root.FS(), nil, report)
	} else {
		err = udp.ServeWithEvents(ctx, sock, transport, root.FS(), report)
	}
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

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

	"github.com/marco/quic/hq"
	"github.com/marco/quic/quic"
	"github.com/marco/quic/udp"
)

func main() {
	addr := flag.String("addr", ":4433", "UDP listen address")
	certPath := flag.String("cert", "cert.pem", "PEM certificate file")
	keyPath := flag.String("key", "key.pem", "PEM private key file")
	rootPath := flag.String("root", ".", "directory to serve")
	once := flag.Bool("once", false, "exit after one connection")
	retry := flag.Bool("retry", false, "validate the source address with QUIC Retry")
	flag.Parse()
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
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{hq.ALPN}}
	log.Printf("serving hq-interop on %s", sock.LocalAddr())
	if *once {
		err = udp.ServeOne(ctx, sock, cfg, root.FS(), nil)
	} else {
		err = udp.Serve(ctx, sock, quic.Config{TLS: cfg, RequireRetry: *retry, Random: rand.Reader, WallTime: time.Now()}, root.FS())
	}
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

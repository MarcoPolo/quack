package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/marco/quic/hq"
	"github.com/marco/quic/udp"
)

func main() {
	addr := flag.String("addr", ":4433", "UDP listen address")
	certPath := flag.String("cert", "cert.pem", "PEM certificate file")
	keyPath := flag.String("key", "key.pem", "PEM private key file")
	rootPath := flag.String("root", ".", "directory to serve")
	once := flag.Bool("once", false, "exit after one connection")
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
	for ctx.Err() == nil {
		err := udp.ServeOne(ctx, sock, cfg, root.FS(), nil)
		if err != nil && ctx.Err() == nil {
			if *once {
				log.Fatal(err)
			}
			log.Print(err)
		}
		if *once {
			return
		}
	}
}

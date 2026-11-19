//go:build linux

// Command quicbenchnet benchmarks HQ downloads over real UDP sockets.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"origin.cursor.com/marcopolo/m-quic/hq"
)

const (
	mQuic   = "m-quic"
	quicGo  = "quic-go"
	timeout = 120 * time.Second
)

func listenUDP(addr netip.AddrPort) (*net.UDPConn, error) {
	network := "udp6"
	if addr.Addr().Is4() {
		network = "udp4"
	}
	sock, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	// Request the same effective minimum as quic-go, subject to the
	// kernel's net.core.rmem_max and wmem_max. Linux doubles these values.
	const buffer = 7 << 20
	if err := errors.Join(sock.SetReadBuffer(buffer), sock.SetWriteBuffer(buffer)); err != nil {
		sock.Close()
		return nil, err
	}
	return sock, nil
}

func serverTLS(certPath, keyPath string) (*tls.Config, error) {
	if (certPath == "") != (keyPath == "") {
		return nil, errors.New("-cert and -key must be supplied together")
	}
	var cert tls.Certificate
	if certPath != "" {
		var err error
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
	} else {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
		if err != nil {
			return nil, err
		}
		cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{hq.ALPN}}, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "server" && args[0] != "client") {
		return errors.New("usage: quicbenchnet server|client [flags]")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	impl := flags.String("impl", mQuic, "m-quic or quic-go")
	report := json.NewEncoder(out)

	if args[0] == "server" {
		address := flags.String("addr", "0.0.0.0:4433", "UDP listen IP:PORT")
		certPath := flags.String("cert", "", "PEM certificate file")
		keyPath := flags.String("key", "", "PEM private key file")
		if err := parseFlags(flags, args[1:], impl); err != nil {
			return err
		}
		addr, err := netip.ParseAddrPort(*address)
		if err != nil {
			return err
		}
		tlsConfig, err := serverTLS(*certPath, *keyPath)
		if err != nil {
			return err
		}
		sock, err := listenUDP(netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))
		if err != nil {
			return err
		}
		defer sock.Close()
		if err := report.Encode(readySample{Type: "ready", Impl: *impl, Addr: sock.LocalAddr().String()}); err != nil {
			return err
		}
		return serve(ctx, *impl, sock, tlsConfig, report.Encode)
	}

	address := flags.String("server", "", "server UDP IP:PORT (benchmark TLS skips peer verification)")
	size := flags.Int64("size", 1<<20, "response bytes per connection")
	runs := flags.Int("n", 1, "number of sequential connections")
	mode := flags.String("mode", "transfer", "transfer or handshake")
	if err := parseFlags(flags, args[1:], impl); err != nil {
		return err
	}
	peer, err := netip.ParseAddrPort(*address)
	if err != nil {
		return fmt.Errorf("-server: %w", err)
	}
	if peer.Port() == 0 || peer.Addr().IsUnspecified() {
		return errors.New("-server requires a destination IP and nonzero port")
	}
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	switch *mode {
	case "handshake":
		*size = 1
	case "transfer":
		if *size < 0 || *size > maxSize {
			return fmt.Errorf("-size must be between 0 and %d", maxSize)
		}
	default:
		return fmt.Errorf("unknown mode %q", *mode)
	}
	if *runs < 1 {
		return errors.New("-n must be positive")
	}
	return runClient(ctx, *impl, peer, *size, *runs, *mode, report.Encode)
}

func parseFlags(flags *flag.FlagSet, args []string, impl *string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", flags.Args())
	}
	if *impl != mQuic && *impl != quicGo {
		return fmt.Errorf("unknown implementation %q", *impl)
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

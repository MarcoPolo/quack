package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/marco/quic/hq"
	"github.com/marco/quic/udp"
)

func main() {
	output := flag.String("out", "-", "output file, or - for stdout")
	root := flag.String("ca", "", "PEM certificate authority file")
	insecure := flag.Bool("insecure", false, "skip certificate verification")
	timeout := flag.Duration("timeout", 30*time.Second, "transfer deadline")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: quicclient [options] https://host[:port]/file")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := fetch(flag.Arg(0), *output, *root, *insecure, *timeout); err != nil {
		log.Fatal(err)
	}
}
func fetch(target, output, root string, insecure bool, timeout time.Duration) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.Path == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("expected an https URL with a hostname and path")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	peer, err := net.ResolveUDPAddr("udp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return err
	}
	cfg := &tls.Config{ServerName: u.Hostname(), NextProtos: []string{hq.ALPN}, InsecureSkipVerify: insecure}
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
	sock, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return err
	}
	defer sock.Close()
	var dst io.Writer = os.Stdout
	if output != "-" {
		f, err := os.Create(output)
		if err != nil {
			return err
		}
		defer f.Close()
		dst = f
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return udp.Fetch(ctx, sock, addr, cfg, u.Path, dst, nil)
}

// Command h3web serves a demo page or a directory over HTTP/3.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func main() {
	addr := flag.String("addr", ":4433", "UDP listen address")
	certPath := flag.String("cert", "", "PEM certificate file")
	keyPath := flag.String("key", "", "PEM private key file")
	dir := flag.String("dir", "", "directory of static files")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *addr, *certPath, *keyPath, *dir); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, addr, certPath, keyPath, dir string) error {
	var cert tls.Certificate
	var err error
	if certPath == "" || keyPath == "" {
		cert, err = selfSigned()
		if err == nil {
			log.Printf("Self-signed certificate SHA-256 fingerprint (lowercase hex): %x", sha256.Sum256(cert.Certificate[0]))
		}
	} else {
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
	}
	if err != nil {
		return err
	}

	var root *os.Root
	if dir != "" {
		root, err = os.OpenRoot(dir)
		if err != nil {
			return err
		}
		defer root.Close()
	}
	sock, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer sock.Close()
	log.Printf("Serving HTTP/3 on %s", sock.LocalAddr())
	return serve(ctx, sock, cert, root)
}

func serve(ctx context.Context, sock net.PacketConn, cert tls.Certificate, root *os.Root) error {
	cfg := quic.Config{
		TLS:      &tls.Config{Certificates: []tls.Certificate{cert}},
		Random:   rand.Reader,
		WallTime: time.Now(),
	}
	return udp.ServeHTTP3(ctx, sock, cfg, func(req h3.Request) h3.Reply {
		reply := respond(req, root)
		log.Printf("%s %q %d %s", req.Method, req.Path, reply.Status, req.RemoteAddr)
		return reply
	})
}

func respond(req h3.Request, root *os.Root) h3.Reply {
	if req.Method != "GET" && req.Method != "HEAD" {
		return h3.Reply{Status: 405, Header: http.Header{"Allow": {"GET, HEAD"}}}
	}
	target, err := url.ParseRequestURI(req.Path)
	if err != nil {
		return h3.Reply{Status: 404}
	}
	if root != nil {
		return staticFile(root, target.Path)
	}
	if target.Path != "/" {
		return h3.Reply{Status: 404}
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>m-quic HTTP/3 demo</title>
<h1>m-quic HTTP/3 demo</h1>
<p>Served by m-quic over HTTP/3.</p>
<p>Path: %s<br>Method: %s<br>Remote address: %s</p>
</html>
`, html.EscapeString(req.Path), html.EscapeString(req.Method), req.RemoteAddr)
	return ok("text/html; charset=utf-8", io.NopCloser(strings.NewReader(page)))
}

func staticFile(root *os.Root, target string) h3.Reply {
	missing := h3.Reply{Status: 404}
	name := strings.TrimPrefix(target, "/")
	if target == "/" {
		name = "."
	} else {
		name = strings.TrimSuffix(name, "/")
		if name == "." || !fs.ValidPath(name) || strings.Contains(name, "\\") {
			return missing
		}
	}
	info, err := root.Stat(name)
	if err == nil && info.IsDir() {
		name = path.Join(name, "index.html")
		info, err = root.Stat(name)
	} else if strings.HasSuffix(target, "/") {
		return missing
	}
	if err != nil || !info.Mode().IsRegular() {
		return missing
	}
	file, err := root.Open(name)
	if err != nil {
		return missing
	}
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return missing
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	return ok(contentType, file)
}

func ok(contentType string, body io.ReadCloser) h3.Reply {
	return h3.Reply{Status: 200, Header: http.Header{"Content-Type": {contentType}}, Body: body}
}

func selfSigned() (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.AddDate(0, 0, 7),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestSelfSigned(t *testing.T) {
	cert, err := selfSigned()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "127.0.0.1"} {
		if err := leaf.VerifyHostname(name); err != nil {
			t.Error(err)
		}
	}
	if fingerprint := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)); len(fingerprint) != 64 {
		t.Fatalf("fingerprint %q has length %d", fingerprint, len(fingerprint))
	}
}

func TestServe(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"index.html": "root index", "sub/index.html": "subdirectory index", "file.html": "<p>file contents</p>",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if reply := respond(h3.Request{Method: "GET", Path: "/file.html"}, root); reply.Status != 200 || reply.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("file reply: %+v", reply)
	} else {
		reply.Body.Close()
	}
	if reply := respond(h3.Request{Method: "GET", Path: "/"}, nil); reply.Status != 200 || reply.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("demo reply: %+v", reply)
	} else {
		reply.Body.Close()
	}

	for _, mode := range []struct {
		name  string
		root  *os.Root
		pages map[string]string
	}{
		{"demo", nil, map[string]string{"/": ""}},
		{"static", root, map[string]string{"/": "root index", "/sub/": "subdirectory index", "/file.html": "<p>file contents</p>"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cert, err := selfSigned()
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AddCert(leaf)
			clientTLS := &tls.Config{ServerName: "127.0.0.1", RootCAs: pool, NextProtos: []string{h3.ALPN}}
			listen := func() *net.UDPConn {
				t.Helper()
				sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { sock.Close() })
				return sock
			}
			server := listen()
			peer := server.LocalAddr().(*net.UDPAddr).AddrPort()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan error, 1)
			go func() { done <- serve(ctx, server, cert, mode.root) }()
			defer func() {
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}()
			for path, want := range mode.pages {
				client := listen()
				var body bytes.Buffer
				if err := udp.Fetch(ctx, client, peer, clientTLS, path, &body, nil); err != nil {
					t.Fatal(err)
				}
				if mode.root == nil {
					for _, part := range []string{"m-quic", "HTTP/3", "Path: /", "Method: GET", client.LocalAddr().String()} {
						if !strings.Contains(body.String(), part) {
							t.Errorf("demo page missing %q: %s", part, &body)
						}
					}
				} else if body.String() != want {
					t.Errorf("%s: got %q, want %q", path, &body, want)
				}
			}
			for _, path := range []string{"/missing", "/%2e%2e/index.html"} {
				var body bytes.Buffer
				err := udp.Fetch(ctx, listen(), peer, clientTLS, path, &body, nil)
				var status *h3.StatusError
				if !errors.As(err, &status) || status.Status != 404 {
					t.Errorf("%s: expected 404, got %v", path, err)
				}
			}
		})
	}
}

func TestDemoPost(t *testing.T) {
	reply := respond(h3.Request{Method: "POST", Path: "/"}, nil)
	if reply.Status != 405 || reply.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST reply: %+v", reply)
	}
}

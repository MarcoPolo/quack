package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"quack.marcopolo.io/h3"
	"quack.marcopolo.io/udp"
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
	if fingerprint := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(fingerprint) {
		t.Fatalf("invalid fingerprint %q", fingerprint)
	}
}

func TestServe(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"sub/index.html": "subdirectory index", "file.html": "<p>file contents</p>",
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
	for _, mode := range []struct {
		name  string
		root  *os.Root
		pages map[string]string
	}{
		{"demo", nil, map[string]string{"/": ""}},
		{"static", root, map[string]string{"/": "", "/sub/": "subdirectory index", "/file.html": "<p>file contents</p>"}},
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
			gitRoot, gitFiles := testRepository(t)
			app := site{static: mode.root, git: gitRoot, port: strconv.Itoa(int(peer.Port()))}
			go func() {
				done <- serveHTTP3(ctx, server, &tls.Config{Certificates: []tls.Certificate{cert}}, app, [32]byte{})
			}()
			for name, contents := range gitFiles {
				mode.pages[gitPath+"/"+name] = contents
			}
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
				if path == "/" {
					for _, part := range []string{"m-quic", "HTTP/3", "git clone https://"} {
						if !strings.Contains(body.String(), part) {
							t.Errorf("demo page missing %q: %s", part, &body)
						}
					}
				} else if body.String() != want {
					t.Errorf("%s: got %q, want %q", path, &body, want)
				}
			}
			for _, path := range []string{"/missing", "/%2e%2e/index.html", gitPath + "/../HEAD", gitPath + "/config"} {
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
	reply := (site{}).reply("POST", nil, "", "HTTP/3", "test", false)
	if reply.Status != 405 || reply.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST reply: %+v", reply)
	}
}

func testRepository(t *testing.T) (*os.Root, map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required")
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo.git")
	gitCommand(t, dir, "init", "source")
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(filepath.Join(source, "README"), []byte("m-quic"), 0600); err != nil {
		t.Fatal(err)
	}
	gitCommand(t, source, "add", "README")
	gitCommand(t, source, "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-m", "initial")
	gitCommand(t, source, "branch", "-M", "main")
	gitCommand(t, dir, "clone", "--bare", source, repo)
	gitCommand(t, repo, "update-server-info")
	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	files := make(map[string]string)
	for _, name := range []string{"HEAD", "info/refs", "objects/info/packs"} {
		data, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(data)
	}
	return root, files
}

func gitCommand(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
}

func TestHTTPS(t *testing.T) {
	root, files := testRepository(t)
	app := site{git: root, domains: []string{"quic.marcopolo.io"}, port: "443"}
	server := httptest.NewUnstartedServer(app)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := server.Client()
	for _, test := range []struct {
		method, path, body, contentType string
		status                          int
	}{
		{"GET", "/", "m-quic", "text/html; charset=utf-8", 200},
		{"HEAD", "/", "", "text/html; charset=utf-8", 200},
		{"GET", gitPath + "/HEAD", files["HEAD"], "text/plain; charset=utf-8", 200},
		{"GET", gitPath + "/info/refs", files["info/refs"], "text/plain; charset=utf-8", 200},
		{"POST", gitPath + "/git-receive-pack", "", "", 405},
		{"GET", "/missing", "", "", 404},
	} {
		req, err := http.NewRequestWithContext(t.Context(), test.method, server.URL+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != test.status || resp.Header.Get("Content-Type") != test.contentType {
			t.Errorf("%s %s: got %s %v", test.method, test.path, resp.Status, resp.Header)
		}
		if test.status == 200 && resp.Header.Get("Alt-Svc") != `h3=":443"; ma=86400` {
			t.Errorf("%s: Alt-Svc = %q", test.path, resp.Header.Get("Alt-Svc"))
		}
		if test.method == "GET" && test.path == "/" {
			for _, part := range []string{test.body, "served over HTTP/2", "git clone https://quic.marcopolo.io/m-quic.git"} {
				if !strings.Contains(string(body), part) {
					t.Errorf("landing page missing %q: %s", part, body)
				}
			}
		} else if string(body) != test.body {
			t.Errorf("%s %s: got %q, want %q", test.method, test.path, body, test.body)
		}
		if test.status == 405 && resp.Header.Get("Allow") != "GET, HEAD" {
			t.Errorf("Allow = %q", resp.Header.Get("Allow"))
		}
	}
	dir := t.TempDir()
	gitCommand(t, dir, "-c", "http.sslVerify=false", "clone", server.URL+gitPath, "clone")
	data, err := os.ReadFile(filepath.Join(dir, "clone", "README"))
	if err != nil || string(data) != "m-quic" {
		t.Fatalf("cloned README = %q, %v", data, err)
	}
}

func TestHTTPRedirectAndACME(t *testing.T) {
	app := site{domains: []string{"quic.marcopolo.io", "quack.marcopolo.io"}, port: "443"}
	_, manager, err := certificates(options{cache: t.TempDir()}, app.domains)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Cache.Put(t.Context(), "test+http-01", []byte("test authorization")); err != nil {
		t.Fatal(err)
	}
	handler := logHTTP(manager.HTTPHandler(http.HandlerFunc(app.redirect)))
	for _, test := range []struct {
		host, path, location, body string
		status                     int
	}{
		{"quic.marcopolo.io", "/?test=1", "https://quic.marcopolo.io/?test=1", "", 301},
		{"QUACK.marcopolo.io.:80", "/quic?test=1", "https://quack.marcopolo.io/quic?test=1", "", 301},
		{"other.example", "/?test=1", "https://quic.marcopolo.io/?test=1", "", 301},
		{"quic.marcopolo.io", challengePath + "test", "", "test authorization", 200},
		{"quack.marcopolo.io", challengePath + "test", "", "test authorization", 200},
		{"other.example", challengePath + "test", "", "", 403},
	} {
		req := httptest.NewRequestWithContext(t.Context(), "GET", test.path, nil)
		req.Host = test.host
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if test.body != "" && resp.Body.String() != test.body {
			t.Errorf("%s %s: got %q, want %q", test.host, test.path, resp.Body, test.body)
		}
		if resp.Code != test.status || resp.Header().Get("Location") != test.location {
			t.Errorf("%s %s: got %d, Location %q", test.host, test.path, resp.Code, resp.Header().Get("Location"))
		}
	}
}

func TestPublicDomains(t *testing.T) {
	for _, test := range []struct {
		value string
		want  []string
	}{
		{"", nil},
		{"quic.marcopolo.io", []string{"quic.marcopolo.io"}},
		{" QUIC.marcopolo.io.,, Quack.marcopolo.io , quic.marcopolo.io", []string{"quic.marcopolo.io", "quack.marcopolo.io"}},
	} {
		if got := publicDomains(test.value); !slices.Equal(got, test.want) {
			t.Errorf("publicDomains(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestCertificateSelection(t *testing.T) {
	domains := []string{"quic.marcopolo.io", "quack.marcopolo.io"}
	cfg, manager, err := certificates(options{cache: t.TempDir()}, domains)
	if err != nil {
		t.Fatal(err)
	}
	get := func(name string) *tls.Certificate {
		t.Helper()
		cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	fallback := get("")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, domain := range domains {
		if get(domain) != fallback {
			t.Fatalf("%s: expected fallback before certificate was loaded", domain)
		}
		cacheCertificate(t, manager.Cache, domain)
		go refreshCertificate(ctx, manager, domain)
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for _, domain := range domains {
		cert := get(domain)
		for cert == fallback {
			select {
			case <-ctx.Done():
				t.Fatalf("%s: certificate was not loaded from cache", domain)
			case <-ticker.C:
				cert = get(domain)
			}
		}
		if err := cert.Leaf.VerifyHostname(domain); err != nil {
			t.Error(err)
		}
		if get(strings.ToUpper(domain)+".") != cert {
			t.Errorf("%s: normalized SNI did not select its cached certificate", domain)
		}
	}
	for _, name := range []string{"", "other.example"} {
		if get(name) != fallback {
			t.Errorf("%q: expected fallback certificate", name)
		}
	}
}

func cacheCertificate(t *testing.T, cache autocert.Cache, domain string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{domain},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, 90),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})...)
	if err := cache.Put(t.Context(), domain, data); err != nil {
		t.Fatal(err)
	}
}

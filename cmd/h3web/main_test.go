package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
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
	app := site{git: root, domain: "quic.marcopolo.io", port: "443"}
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
	app := site{domain: "quic.marcopolo.io", port: "443"}
	cache := autocert.DirCache(t.TempDir())
	if err := cache.Put(t.Context(), "test+http-01", []byte("test authorization")); err != nil {
		t.Fatal(err)
	}
	manager := &autocert.Manager{HostPolicy: autocert.HostWhitelist(app.domain), Cache: cache}
	server := httptest.NewServer(logHTTP(manager.HTTPHandler(http.HandlerFunc(app.redirect))))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, test := range []struct {
		path, location, body string
		status               int
	}{
		{"/?test=1", "https://quic.marcopolo.io/?test=1", "", 301},
		{challengePath + "test", "", "test authorization", 200},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = app.domain
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if test.body != "" && string(body) != test.body {
			t.Errorf("%s: got %q, want %q", test.path, body, test.body)
		}
		if resp.StatusCode != test.status || resp.Header.Get("Location") != test.location {
			t.Errorf("%s: got %s, Location %q", test.path, resp.Status, resp.Header.Get("Location"))
		}
	}
}

func TestCertificateSelection(t *testing.T) {
	const domain = "quic.marcopolo.io"
	cfg, manager, err := certificates(options{domain: domain, cache: t.TempDir()})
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
	fallback := get(domain)
	issued := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}}
	manager.current.Store(issued)
	if get(domain) != issued || get("") != fallback || get("other.example") != fallback {
		t.Fatal("certificate selection did not preserve the fallback for other names")
	}
}

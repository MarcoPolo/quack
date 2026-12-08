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

	"github.com/marcopolo/simnet"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"quack.marcopolo.io/h3"
	"quack.marcopolo.io/quic"
	"quack.marcopolo.io/udp"
)

const (
	gitPath      = "/" + gitRepo
	vanityMeta   = `<meta name="go-import" content="quack.marcopolo.io git https://github.com/MarcoPolo/quack">`
	vanitySource = `<meta name="go-source" content="quack.marcopolo.io https://github.com/MarcoPolo/quack https://github.com/MarcoPolo/quack/tree/main{/dir} https://github.com/MarcoPolo/quack/blob/main{/dir}/{file}#L{line}">`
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
			router := &simnet.PerfectRouter{}
			port := 4433
			listen := func() simulatedPacketConn {
				addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: port}
				port++
				sock := simnet.NewSimConn(addr)
				sock.SetUpPacketReceiver(router)
				router.AddNode(addr, sock)
				t.Cleanup(func() { sock.Close() })
				return simulatedPacketConn{sock}
			}
			server := listen()
			peer := server.LocalAddr().(*net.UDPAddr).AddrPort()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan error, 1)
			gitRoot, gitFiles := testRepository(t)
			app := site{static: mode.root, git: gitRoot, port: strconv.Itoa(int(peer.Port())), goRepo: defaultGoRepo}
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
					for _, part := range []string{"<title>quack</title>", "<h1>quack</h1>", "HTTP/3", "git clone https://github.com/MarcoPolo/quack"} {
						if !strings.Contains(body.String(), part) {
							t.Errorf("demo page missing %q: %s", part, &body)
						}
					}
				} else if body.String() != want {
					t.Errorf("%s: got %q, want %q", path, &body, want)
				}
			}
			for _, path := range []string{"/missing", "/%2e%2e/index.html", gitPath + "/../HEAD"} {
				var body bytes.Buffer
				err := udp.Fetch(ctx, listen(), peer, clientTLS, path, &body, nil)
				var status *h3.StatusError
				if !errors.As(err, &status) || status.Status != 404 {
					t.Errorf("%s: expected 404, got %v", path, err)
				}
			}
			for _, test := range []struct {
				host, path string
				wantMeta   bool
			}{
				{"quack.marcopolo.io", "/?go-get=1", true},
				{"quack.marcopolo.io", "/quic?go-get=1", true},
				{"quic.marcopolo.io", "/?go-get=1", false},
			} {
				var body bytes.Buffer
				cfg := quic.Config{TLS: clientTLS, Random: rand.Reader, WallTime: time.Now()}
				requests := []udp.Request{{Path: test.path, Destination: &body}}
				opts := udp.FetchOptions{Authority: test.host, ReturnAfterClose: true}
				if err := udp.FetchManyWithOptions(ctx, listen(), peer, cfg, requests, nil, opts); err != nil {
					t.Fatal(err)
				}
				if test.wantMeta && (!strings.Contains(body.String(), vanityMeta) || !strings.Contains(body.String(), vanitySource)) ||
					!test.wantMeta && strings.Contains(body.String(), `name="go-import"`) {
					t.Errorf("%s%s: unexpected body %q", test.host, test.path, &body)
				}
			}
		})
	}
}

type simulatedPacketConn struct{ *simnet.SimConn }

func (c simulatedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.SimConn.ReadFrom(b)
	if errors.Is(err, simnet.ErrDeadlineExceeded) {
		err = os.ErrDeadlineExceeded
	}
	return n, addr, err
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
	if err := os.WriteFile(filepath.Join(source, "README"), []byte("quack"), 0600); err != nil {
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
		{"GET", "/", "<h1>quack</h1>", "text/html; charset=utf-8", 200},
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
			for _, part := range []string{test.body, "served over HTTP/2", "git clone https://github.com/MarcoPolo/quack"} {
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
	if err != nil || string(data) != "quack" {
		t.Fatalf("cloned README = %q, %v", data, err)
	}
}

func TestVanityHTTP2(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go (&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{
		Context: ctx,
		Handler: site{port: "443", goRepo: defaultGoRepo},
	})
	conn, err := (&http2.Transport{}).NewClientConn(client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, test := range []struct {
		method, host, path, contains string
		status                       int
	}{
		{"GET", "quack.marcopolo.io", "/?go-get=1", vanityMeta, 200},
		{"GET", "QUACK.marcopolo.io.:443", "/h3?x=1&go-get=1", vanityMeta, 200},
		{"GET", "quack.marcopolo.io", "/udp?go-get", vanityMeta, 200},
		{"GET", "quack.marcopolo.io", "/quack.git/info/refs?go-get=1", vanityMeta, 200},
		{"HEAD", "quack.marcopolo.io", "/quic?go-get=1", "", 200},
		{"GET", "quack.marcopolo.io", "/", "<h1>quack</h1>", 200},
		{"GET", "quack.marcopolo.io", "/?go-get=0", "<h1>quack</h1>", 200},
		{"GET", "quic.marcopolo.io", "/?go-get=1", "<h1>quack</h1>", 200},
		{"POST", "quack.marcopolo.io", "/?go-get=1", "", 405},
	} {
		req, err := http.NewRequestWithContext(ctx, test.method, "https://"+test.host+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := conn.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 || resp.StatusCode != test.status ||
			test.status == 200 && resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s %s: got %s %s %v", test.method, req.URL, resp.Proto, resp.Status, resp.Header)
		}
		if !strings.Contains(string(body), test.contains) ||
			(test.contains == "" && len(body) != 0) ||
			(test.contains == vanityMeta && (!bytes.Contains(body, []byte(vanitySource)) ||
				!bytes.Contains(body, []byte("<body>go get quack.marcopolo.io</body>")))) ||
			(test.contains != vanityMeta && (bytes.Contains(body, []byte(`name="go-import"`)) || bytes.Contains(body, []byte(`name="go-source"`)))) {
			t.Errorf("%s %s: unexpected body %q", test.method, req.URL, body)
		}
	}
}

func TestCustomGoRepo(t *testing.T) {
	repo, err := parseGoRepo("https://git.example.org/team/project/")
	if err != nil {
		t.Fatal(err)
	}
	app := site{port: "443", goRepo: repo}
	req := httptest.NewRequest("GET", "https://quack.marcopolo.io/pkg?go-get=1", nil)
	resp := httptest.NewRecorder()
	app.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("got HTTP status %d", resp.Code)
	}
	for _, tag := range []string{
		`<meta name="go-import" content="quack.marcopolo.io git https://git.example.org/team/project">`,
		`<meta name="go-source" content="quack.marcopolo.io https://git.example.org/team/project https://git.example.org/team/project/tree/main{/dir} https://git.example.org/team/project/blob/main{/dir}/{file}#L{line}">`,
	} {
		if !strings.Contains(resp.Body.String(), tag) {
			t.Errorf("missing %s in %q", tag, resp.Body)
		}
	}
}

func TestGoRepoPages(t *testing.T) {
	const customRepo = "https://git.example.org/team/project"
	for _, test := range []struct {
		configured string
		path       string
		want       string
	}{
		{customRepo, "/", "<pre>git clone " + customRepo + "</pre>"},
		{"", "/", "<pre>git clone " + defaultGoRepo + "</pre>"},
		{"", "/pkg?go-get=1", `name="go-import" content="quack.marcopolo.io git ` + defaultGoRepo + `"`},
		{"", "/pkg?go-get=1", `name="go-source" content="quack.marcopolo.io ` + defaultGoRepo + " "},
	} {
		app := site{port: "443", goRepo: test.configured}
		req := httptest.NewRequest("GET", "https://quack.marcopolo.io"+test.path, nil)
		resp := httptest.NewRecorder()
		app.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), test.want) {
			t.Errorf("repository %q, path %s: want %q, got status %d and body %q", test.configured, test.path, test.want, resp.Code, resp.Body)
		}
	}
}

func TestInvalidGoRepo(t *testing.T) {
	for _, repo := range []string{"", "http://example.org/repo", "https:/repo", "https://example.org/my repo", "https://example.org/repo?query", "https://example.org/repo#fragment"} {
		if err := run(t.Context(), options{goRepo: repo}); err == nil || !strings.Contains(err.Error(), "-go-repo must be an HTTPS repository URL") {
			t.Errorf("-go-repo %q: got %v", repo, err)
		}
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

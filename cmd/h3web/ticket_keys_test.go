package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestTicketKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ticket-keys")
	now := time.Now()
	load := func(at time.Time) [][32]byte {
		t.Helper()
		keys, err := loadTicketKeys(path, at)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	original := load(now)
	loaded := load(now.Add(time.Hour))
	if !slices.Equal(original, loaded) {
		t.Fatal("startup replaced fresh keys")
	}

	cert, err := selfSigned()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cache := tls.NewLRUClientSessionCache(1)
	clientTLS := &tls.Config{ServerName: "localhost", RootCAs: roots, ClientSessionCache: cache, MinVersion: tls.VersionTLS13}
	connect := func(keys [][32]byte) bool {
		t.Helper()
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "ok")
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		server.TLS.SetSessionTicketKeys(keys)
		server.StartTLS()
		defer server.Close()
		tr := &http.Transport{TLSClientConfig: clientTLS}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.TLS.DidResume
	}
	if connect(original) {
		t.Fatal("first connection unexpectedly resumed")
	}
	ticket, ok := cache.Get("localhost")
	if !ok || !connect(loaded) {
		t.Fatal("fresh config could not resume with persisted keys")
	}

	rotated := load(now.Add(ticketKeyRotation))
	cache.Put("localhost", ticket)
	if rotated[0] == original[0] || rotated[1] != original[0] || !connect(rotated) {
		t.Fatal("rotation failed to retain the previous key for resumption")
	}
	next := load(now.Add(2 * ticketKeyRotation))
	cache.Put("localhost", ticket)
	if next[1] != rotated[0] || connect(next) {
		t.Fatal("second rotation kept a retired key")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("key file mode = %o", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[13] ^= 1
	for _, invalid := range [][]byte{data, data[:len(ticketKeyMagic)]} {
		if err := os.WriteFile(path, invalid, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTicketKeys(path, now); err == nil {
			t.Fatal("corrupt key file was accepted")
		}
	}
}

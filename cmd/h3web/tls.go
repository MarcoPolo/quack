package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

type certificateManager struct {
	*autocert.Manager
	// The domain entries are fixed at startup. Each polling goroutine updates
	// its domain's certificate independently.
	current map[string]*atomic.Pointer[tls.Certificate]
}

func certificates(opt options, domains []string) (*tls.Config, *certificateManager, error) {
	if (opt.cert == "") != (opt.key == "") {
		return nil, nil, errors.New("-cert and -key must be set together")
	}
	if opt.cert != "" {
		cert, err := tls.LoadX509KeyPair(opt.cert, opt.key)
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil, err
	}

	fallback, err := selfSigned()
	if err != nil {
		return nil, nil, err
	}
	log.Printf("Self-signed certificate SHA-256 fingerprint (lowercase hex): %x", sha256.Sum256(fallback.Certificate[0]))
	if len(domains) == 0 {
		return &tls.Config{Certificates: []tls.Certificate{fallback}}, nil, nil
	}
	manager := &certificateManager{
		Manager: &autocert.Manager{
			Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(domains...),
			Cache: autocert.DirCache(opt.cache),
		},
		current: make(map[string]*atomic.Pointer[tls.Certificate], len(domains)),
	}
	for _, domain := range domains {
		manager.current[domain] = new(atomic.Pointer[tls.Certificate])
	}
	return &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if current := manager.current[normalizeDomain(hello.ServerName)]; current != nil {
			if cert := current.Load(); cert != nil && time.Now().Before(cert.Leaf.NotAfter) {
				return cert, nil
			}
		}
		return &fallback, nil
	}}, manager, nil
}

// Each domain has its own goroutine because issuance may block.
// Polling also picks up renewals performed by autocert.
func refreshCertificate(ctx context.Context, manager *certificateManager, domain string) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	hello := &tls.ClientHelloInfo{
		ServerName:   domain,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	for ctx.Err() == nil {
		cert, err := manager.GetCertificate(hello)
		if err != nil {
			log.Printf("ACME certificate for %s: %v", domain, err)
		} else {
			manager.current[domain].Store(cert)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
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
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

package testutil

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"math/rand"
	"time"
)

const Size = 1 << 20

func Payload() []byte {
	b := make([]byte, Size)
	rand.New(rand.NewSource(1)).Read(b)
	return b
}
func TLS() (client, server *tls.Config, err error) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.New(rand.NewSource(2)), cert, cert, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	clock := func() time.Time { return now }
	client = &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"hq-interop"}, Time: clock}
	server = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}, NextProtos: []string{"hq-interop"}, Time: clock}
	return client, server, nil
}

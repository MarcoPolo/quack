// Package tlsinterop supplies process-wide TLS settings for interop commands.
package tlsinterop

import (
	"crypto/tls"
	_ "unsafe" // required by go:linkname
)

// These symbols are retained by crypto/tls for QUIC implementations using them.
//
//go:linkname suites crypto/tls.defaultCipherSuitesTLS13
var suites []uint16

//go:linkname suitesNoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var suitesNoAES []uint16

// ChaChaOnly sets the TLS 1.3 offer and selection lists for this process.
// Call once at startup, before creating any TLS connections.
func ChaChaOnly() {
	suites = []uint16{tls.TLS_CHACHA20_POLY1305_SHA256}
	suitesNoAES = suites
}

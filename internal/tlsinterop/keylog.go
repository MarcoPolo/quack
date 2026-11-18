package tlsinterop

import "os"

// KeyLog opens the optional NSS key log used by the interop runner.
func KeyLog() (*os.File, error) {
	path := os.Getenv("SSLKEYLOGFILE")
	if path == "" {
		return nil, nil
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
}

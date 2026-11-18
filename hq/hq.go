// Package hq implements the hq-interop request format.
package hq

import (
	"bytes"
	"errors"
	"io/fs"
	"strings"

	"github.com/marco/quic/quic"
)

const ALPN = "hq-interop"
const MaxRequest = 4096

var ErrRequest = errors.New("hq: invalid request")

func Request(c *quic.Conn, path string) (uint64, error) {
	if len(path) == 0 || path[0] != '/' || len(path) > MaxRequest-6 || strings.ContainsAny(path, "\r\n ") {
		return 0, ErrRequest
	}
	id, err := c.OpenStream()
	if err != nil {
		return 0, err
	}
	_, err = c.Write(id, []byte("GET "+path+"\r\n"), true)
	return id, err
}

type Responder struct {
	Files    fs.FS
	requests [8][MaxRequest]byte
	n        [8]int
	done     [8]bool
}

func (r *Responder) Step(c *quic.Conn) error {
	for i := range r.done {
		id := uint64(i) * 4
		if r.done[i] || !c.StreamOpen(id) {
			continue
		}
		s := r.requests[i][:]
		n, fin := c.Read(id, s[r.n[i]:])
		r.n[i] += n
		s = s[:r.n[i]]
		if !fin && !bytes.HasSuffix(s, []byte("\r\n")) {
			if len(s) == MaxRequest {
				return ErrRequest
			}
			continue
		}
		if !bytes.HasPrefix(s, []byte("GET /")) || !bytes.HasSuffix(s, []byte("\r\n")) {
			return ErrRequest
		}
		path := string(s[5 : len(s)-2])
		if !fs.ValidPath(path) || strings.ContainsAny(path, "\r\n ") {
			return ErrRequest
		}
		data, err := fs.ReadFile(r.Files, path)
		if err != nil {
			return err
		}
		if _, err = c.Write(id, data, true); err != nil {
			return err
		}
		r.done[i] = true
	}
	return nil
}
func (r *Responder) Complete(c *quic.Conn) bool {
	haveResponse := false
	for i, done := range r.done {
		if c.StreamOpen(uint64(i)*4) && !done {
			return false
		}
		haveResponse = haveResponse || done
	}
	return haveResponse
}

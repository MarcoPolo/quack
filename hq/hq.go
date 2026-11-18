// Package hq implements the hq-interop request format.
package hq

import (
	"bytes"
	"errors"
	"io/fs"
	"strings"

	"origin.cursor.com/marcopolo/m-quic/quic"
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

type requestState struct {
	id           uint64
	data         [MaxRequest]byte
	n            int
	active, done bool
}

type Responder struct {
	Files          fs.FS
	requests       []requestState
	inlineRequests [quic.MaxConcurrentStreams]requestState
	served         int
}

func (r *Responder) Step(c *quic.Conn) error {
	if r.requests == nil {
		if slots := c.StreamSlots(); slots <= len(r.inlineRequests) {
			r.requests = r.inlineRequests[:slots]
		} else {
			r.requests = make([]requestState, slots)
		}
	}
	for i := range r.requests {
		s := &r.requests[i]
		if s.active && !c.StreamOpen(s.id) {
			*s = requestState{}
		}
	}
	for id := range c.Streams() {
		var state, free *requestState
		for i := range r.requests {
			s := &r.requests[i]
			if s.active && s.id == id {
				state = s
				break
			}
			if !s.active {
				free = s
			}
		}
		if state == nil {
			state = free
			state.id, state.active = id, true
		}
		if state.done {
			continue
		}
		n, fin := c.Read(id, state.data[state.n:])
		state.n += n
		s := state.data[:state.n]
		if !fin {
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
		state.done = true
		r.served++
	}
	return nil
}

// Served returns the number of HQ request streams handled on this connection.
func (r *Responder) Served() int { return r.served }

func (r *Responder) Complete() bool {
	if r.served == 0 {
		return false
	}
	for _, s := range r.requests {
		if s.active && !s.done {
			return false
		}
	}
	return true
}

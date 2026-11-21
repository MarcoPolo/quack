// Package hq implements the hq-interop request format.
package hq

import (
	"bytes"
	"errors"
	"io"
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
	bytes        uint64
	active, done bool
	file         fs.File
}

type Responder struct {
	Files          fs.FS
	requests       []requestState
	inlineRequests [quic.MaxConcurrentStreams]requestState
	served         int
	servedBytes    uint64
	chunk          [32 << 10]byte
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
			s.close()
			*s = requestState{}
		}
	}
	for id := range c.Streams() {
		if id&2 != 0 {
			continue
		}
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
		if code, received, sending := c.StreamReset(id); received {
			state.close()
			state.done = true
			if !sending && c.StreamOpen(id) {
				if err := c.ResetStream(id, code); err != nil {
					return err
				}
			}
			continue
		} else if sending && !state.done {
			state.close()
			for {
				n, fin := c.Read(id, r.chunk[:])
				state.done = fin
				if fin || n < len(r.chunk) {
					break
				}
			}
			continue
		}
		if state.done {
			continue
		}
		if state.file == nil {
			n, fin := c.Read(id, state.data[state.n:])
			state.n += n
			request := state.data[:state.n]
			if !fin {
				if len(request) == MaxRequest {
					return ErrRequest
				}
				continue
			}
			if !bytes.HasPrefix(request, []byte("GET /")) || !bytes.HasSuffix(request, []byte("\r\n")) {
				return ErrRequest
			}
			path := string(request[5 : len(request)-2])
			if !fs.ValidPath(path) || strings.ContainsAny(path, "\r\n ") {
				return ErrRequest
			}
			file, err := r.Files.Open(path)
			if err != nil {
				return err
			}
			state.file = file
		}
		for credit := c.WriteCapacity(id); credit > 0; credit = c.WriteCapacity(id) {
			n, err := state.file.Read(r.chunk[:min(credit, len(r.chunk))])
			if err != nil && err != io.EOF {
				return err
			}
			fin := err == io.EOF
			if _, err := c.Write(id, r.chunk[:n], fin); err != nil {
				return err
			}
			state.bytes += uint64(n)
			if fin {
				state.close()
				state.done = true
				r.served++
				r.servedBytes += state.bytes
				break
			}
			if n == 0 {
				return io.ErrNoProgress
			}
		}
	}
	return nil
}

func (s *requestState) close() {
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

// Close releases files still open when a connection ends.
func (r *Responder) Close() {
	for i := range r.requests {
		r.requests[i].close()
	}
}

// Served returns the number of HQ request streams handled on this connection.
func (r *Responder) Served() int { return r.served }

// ServedBytes is the total response size of streams for which FIN was queued.
func (r *Responder) ServedBytes() uint64 { return r.servedBytes }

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

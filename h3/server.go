package h3

import (
	"errors"
	"io"
	"io/fs"
	"net/url"
	"strings"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

type request struct {
	message message
	file    fs.File
	status  string
	done    bool
}

// Responder serves GET requests from Files.
type Responder struct {
	Files          fs.FS
	session        session
	requests       map[uint64]*request
	served         int
	servedBytes    uint64
	nextUnaccepted uint64
}

// Step processes available requests and queues response data.
func (r *Responder) Step(c *quic.Conn) error {
	r.session.server = true
	if err := r.session.step(c); err != nil {
		return err
	}
	if !c.Ready() || c.State() != quic.Active {
		return nil
	}
	for id, req := range r.requests {
		if !c.StreamOpen(id) {
			req.close()
			delete(r.requests, id)
		}
	}
	for id := range c.Streams() {
		if id&3 != 0 {
			continue
		}
		req := r.requests[id]
		if req == nil {
			if r.requests == nil {
				r.requests = make(map[uint64]*request)
			}
			req = &request{message: message{request: true}}
			r.requests[id] = req
		}
		if err := r.stepRequest(c, id, req); err != nil {
			return err
		}
	}
	return r.session.receiveDatagrams(c, func(id uint64) bool {
		req := r.requests[id]
		return req != nil && req.message.headers
	})
}

func (r *Responder) stepRequest(c *quic.Conn, id uint64, req *request) error {
	buf := r.session.scratch[:]
	if code, reset, sending := c.StreamReset(id); reset {
		req.close()
		req.done = true
		if !sending && c.StreamOpen(id) {
			return c.ResetStream(id, code)
		}
		return nil
	} else if sending && !req.done {
		req.close()
		for {
			n, fin := c.Read(id, buf)
			req.done = fin
			if fin || n == 0 {
				return nil
			}
		}
	}
	if req.done {
		return nil
	}
	if req.status == "" || req.message.method == datagramMethod {
		if req.status == "" && r.session.sentGoaway {
			req.done = true
			return c.ResetStream(id, uint64(requestRejected))
		}
		for {
			n, fin := c.Read(id, buf)
			if err := req.message.feed(buf[:n], fin, nil); err != nil {
				return err
			}
			if req.message.method == datagramMethod && req.message.headers {
				if err := r.stepDatagramRequest(c, id, req, fin); err != nil {
					return err
				}
				if fin || n == 0 {
					return nil
				}
				continue
			}
			if fin {
				break
			}
			if n == 0 {
				return nil
			}
		}
		r.nextUnaccepted = max(r.nextUnaccepted, id+4)
		if err := r.open(req); err != nil {
			return err
		}
		headers := encodeFields(nil, field{":status", req.status})
		if _, err := c.Write(id, appendFrame(nil, headersFrame, headers), req.file == nil); err != nil {
			return err
		}
		if req.file == nil {
			req.done = true
			r.served++
			return nil
		}
	}
	for credit := c.WriteCapacity(id); credit > 5; credit = c.WriteCapacity(id) {
		n, err := req.file.Read(buf[5:min(credit, len(buf))])
		if err != nil && err != io.EOF {
			return err
		}
		fin := err == io.EOF
		var header [5]byte
		prefix := appendVarint(header[:0], dataFrame)
		prefix = appendVarint(prefix, uint64(n))
		start := 5 - len(prefix)
		copy(buf[start:], prefix)
		if n == 0 {
			if !fin {
				return io.ErrNoProgress
			}
			start = 5
		}
		if _, err := c.Write(id, buf[start:5+n], fin); err != nil {
			return err
		}
		r.servedBytes += uint64(n)
		if fin {
			req.close()
			req.done = true
			r.served++
			break
		}
	}
	return nil
}

func (r *Responder) stepDatagramRequest(c *quic.Conn, id uint64, req *request, fin bool) error {
	if req.status == "" {
		r.nextUnaccepted = max(r.nextUnaccepted, id+4)
		req.status = "200"
		headers := encodeFields(nil, field{":status", req.status})
		if _, err := c.Write(id, appendFrame(nil, headersFrame, headers), fin); err != nil {
			return err
		}
		r.session.enableDatagramRequest(id)
	} else if fin {
		if _, err := c.Write(id, nil, true); err != nil {
			return err
		}
	}
	req.done = fin
	if fin {
		r.served++
	}
	return nil
}

func (r *Responder) open(req *request) error {
	req.status = "404"
	if req.message.method != "GET" {
		req.status = "405"
		return nil
	}
	target, err := url.ParseRequestURI(req.message.path)
	if err != nil {
		return messageError
	}
	name := strings.TrimPrefix(target.Path, "/")
	if !fs.ValidPath(name) {
		return nil
	}
	f, err := r.Files.Open(name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return err
	}
	req.status, req.file = "200", f
	return nil
}

func (r *request) close() {
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
}

// Close releases any open files.
func (r *Responder) Close() {
	for _, req := range r.requests {
		req.close()
	}
}

func (r *Responder) Served() int         { return r.served }
func (r *Responder) ServedBytes() uint64 { return r.servedBytes }
func (r *Responder) Complete() bool {
	if r.served == 0 {
		return false
	}
	for _, req := range r.requests {
		if !req.done {
			return false
		}
	}
	return true
}

// StartClose queues GOAWAY. RFC 9114 gives its stream ID an exclusive bound.
func (r *Responder) StartClose(c *quic.Conn) (bool, error) {
	return r.session.startClose(c, r.nextUnaccepted)
}

// GoawayAcknowledged reports whether the peer acknowledged the GOAWAY bytes.
func (r *Responder) GoawayAcknowledged(c *quic.Conn) bool {
	return r.session.goawayAcknowledged(c)
}

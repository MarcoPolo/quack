package h3

import (
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

type request struct {
	message message
	body    io.ReadCloser
	headers http.Header
	status  string
	done    bool
	stopped bool
}

// Request describes an HTTP/3 request. Path is the original :path value.
type Request struct {
	Method, Path, Authority string
	RemoteAddr              netip.AddrPort
	// EarlyData reports whether the request stream received QUIC 0-RTT data.
	EarlyData bool
}

// Reply describes a final response. The responder closes Body when finished,
// including for HEAD requests. Header names and values must be valid for HTTP/3.
type Reply struct {
	Status int
	Header http.Header
	Body   io.ReadCloser
}

// Handler handles a request after its stream is read.
type Handler func(Request) Reply

// Responder serves requests using Handler, or serves files when Handler is nil.
type Responder struct {
	Files          fs.FS
	Handler        Handler
	RemoteAddr     netip.AddrPort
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
	if c.State() != quic.Active || (!c.Ready() && !c.AcceptingEarlyData()) {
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
			req = &request{message: message{request: true, acceptRequestBody: r.Handler != nil}}
			r.requests[id] = req
		}
		if err := r.stepRequest(c, id, req); err != nil {
			return err
		}
	}
	return r.session.receiveDatagrams(c, func(id uint64) bool {
		req := r.requests[id]
		return req != nil && !req.message.rejectEarly() && req.message.headers
	})
}

func (r *Responder) stepRequest(c *quic.Conn, id uint64, req *request) error {
	if req.done && req.message.rejectEarly() {
		return req.stopRejectedUpload(c, id)
	}
	req.message.early = req.message.early || c.StreamReceivedEarlyData(id)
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
	datagrams := r.Handler == nil && req.message.method == datagramMethod
	if req.status == "" || datagrams {
		if req.status == "" && r.session.sentGoaway {
			req.done = true
			return c.ResetStream(id, uint64(requestRejected))
		}
		for {
			n, fin := c.Read(id, buf)
			if err := req.message.feed(buf[:n], fin, nil); err != nil {
				return err
			}
			if req.message.rejectEarly() {
				break
			}
			if r.Handler == nil && req.message.method == datagramMethod && req.message.headers {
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
		fields := []field{{":status", req.status}}
		for name, values := range req.headers {
			for _, value := range values {
				fields = append(fields, field{strings.ToLower(name), value})
			}
		}
		headers := encodeFields(nil, fields...)
		if _, err := c.Write(id, appendFrame(nil, headersFrame, headers), req.body == nil); err != nil {
			return err
		}
		if req.body == nil {
			req.done = true
			r.served++
			if req.message.rejectEarly() {
				return req.stopRejectedUpload(c, id)
			}
			return nil
		}
	}
	for credit := c.WriteCapacity(id); credit > 5; credit = c.WriteCapacity(id) {
		n, err := req.body.Read(buf[5:min(credit, len(buf))])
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

func (req *request) stopRejectedUpload(c *quic.Conn, id uint64) error {
	if req.stopped {
		c.StreamReset(id)
		return nil
	}
	if !c.Ready() {
		return nil
	}
	req.stopped = true
	// The response stays open for transmission even if the peer resets its upload.
	return c.StopStream(id, NoError)
}

func (r *Responder) open(req *request) error {
	if req.message.rejectEarly() {
		req.status = strconv.Itoa(http.StatusTooEarly)
		return nil
	}
	if r.Handler != nil {
		reply := r.Handler(Request{
			Method: req.message.method, Path: req.message.path, Authority: req.message.authority,
			RemoteAddr: r.RemoteAddr, EarlyData: req.message.early,
		})
		req.status, req.headers, req.body = strconv.Itoa(reply.Status), reply.Header, reply.Body
		if req.message.method == "HEAD" {
			req.close()
		}
		return nil
	}
	req.status = "404"
	if req.message.method != "GET" && req.message.method != "HEAD" {
		req.status = "405"
		req.headers = http.Header{"Allow": {"GET, HEAD"}}
		return nil
	}
	target, err := url.ParseRequestURI(req.message.path)
	if err != nil {
		return messageError
	}
	name := strings.TrimPrefix(target.Path, "/")
	if target.Path == "/" {
		name = "."
	} else {
		name = strings.TrimSuffix(name, "/")
		if name == "." {
			return nil
		}
	}
	if !fs.ValidPath(name) || r.Files == nil {
		return nil
	}
	info, err := fs.Stat(r.Files, name)
	if err == nil && info.IsDir() {
		name = path.Join(name, "index.html")
		info, err = fs.Stat(r.Files, name)
	} else if err == nil && strings.HasSuffix(target.Path, "/") {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	f, err := r.Files.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return err
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.status, req.headers, req.body = "200", http.Header{"Content-Type": {contentType}}, f
	if req.message.method == "HEAD" {
		req.close()
	}
	return nil
}

func (r *request) close() {
	if r.body != nil {
		r.body.Close()
		r.body = nil
	}
}

// Close releases any open response bodies.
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

// ResponsesAcknowledged reports whether all served responses have finished
// and the peer has acknowledged their stream writes.
func (r *Responder) ResponsesAcknowledged(c *quic.Conn) bool {
	if !r.Complete() {
		return false
	}
	for id := range r.requests {
		if c.StreamWritePending(id) {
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

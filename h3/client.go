package h3

import (
	"fmt"
	"io"
	"net/url"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

// Client manages one client-side HTTP/3 session.
type Client struct {
	Authority string
	session   session
}

// Step opens the local critical streams and receives peer control traffic.
func (cl *Client) Step(c *quic.Conn) error {
	if err := cl.session.step(c); err != nil {
		return err
	}
	return cl.session.receiveDatagrams(c, nil)
}

// Request sends a GET. ErrStream is retryable when stream credit is exhausted.
func (cl *Client) Request(c *quic.Conn, path string) (uint64, error) {
	return cl.request(c, path, "GET")
}

// RequestDatagrams opens a DATAGRAM request with an open send side.
// Finish the request with c.Write(id, nil, true) once done sending.
func (cl *Client) RequestDatagrams(c *quic.Conn, path string) (uint64, error) {
	if !cl.session.datagramsReady(c) {
		return 0, ErrDatagramsUnavailable
	}
	return cl.request(c, path, datagramMethod)
}

func (cl *Client) request(c *quic.Conn, path, method string) (uint64, error) {
	if !c.Ready() {
		return 0, quic.ErrStream
	}
	if cl.session.goaway || cl.session.sentGoaway {
		return 0, requestRejected
	}
	if len(path) == 0 || path[0] != '/' || len(path)+len(cl.Authority) > 4096 || cl.Authority == "" {
		return 0, messageError
	}
	if _, err := url.ParseRequestURI(path); err != nil {
		return 0, messageError
	}
	id, err := c.OpenStream()
	if err != nil {
		return 0, err
	}
	b := encodeFields(nil, field{":method", method}, field{":scheme", "https"}, field{":authority", cl.Authority}, field{":path", path})
	_, err = c.Write(id, appendFrame(nil, headersFrame, b), method != datagramMethod)
	if err == nil && method == datagramMethod {
		cl.session.enableDatagramRequest(id)
	}
	return id, err
}

// Response parses one response incrementally.
type Response struct{ message message }

// Status returns the final HTTP status, or zero until HEADERS arrive.
func (r *Response) Status() int { return r.message.status }

// Read reads available response frames, writing DATA for status 200 to dst.
func (r *Response) Read(c *quic.Conn, id uint64, buf []byte, dst io.Writer) (bool, error) {
	for {
		n, fin := c.Read(id, buf)
		if err := r.message.feed(buf[:n], fin, dst); err != nil {
			return false, err
		}
		if fin || n == 0 {
			return fin, nil
		}
	}
}

// StatusError reports a completed response with an unsuccessful status.
type StatusError struct {
	Path   string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("HTTP/3 GET %q returned status %d", e.Path, e.Status)
}

// StartClose queues GOAWAY with push ID zero. Drive QUIC until the frame is
// sent before starting the connection close.
func (cl *Client) StartClose(c *quic.Conn) (bool, error) { return cl.session.startClose(c, 0) }

// GoawayAcknowledged reports whether the peer acknowledged the GOAWAY bytes.
func (cl *Client) GoawayAcknowledged(c *quic.Conn) bool {
	return cl.session.goawayAcknowledged(c)
}

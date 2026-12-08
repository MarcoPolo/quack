package h3

import (
	"errors"

	"quack.marcopolo.io/quic"
)

const (
	datagramMethod     = "DATAGRAM"
	maxQuarterStreamID = 1<<60 - 1
	maxQueuedDatagrams = 8
)

// ErrDatagramsUnavailable means HTTP Datagrams have not been negotiated.
var ErrDatagramsUnavailable = errors.New("h3: HTTP Datagrams unavailable")

type httpDatagram struct {
	id   uint64
	size int
	data [sessionScratchSize]byte
}

type datagramQueue struct {
	slots       [maxQueuedDatagrams]httpDatagram
	head, count int
}

func (q *datagramQueue) push(id uint64, data []byte) {
	if q.count == len(q.slots) {
		return
	}
	d := &q.slots[(q.head+q.count)%len(q.slots)]
	d.id, d.size = id, copy(d.data[:], data)
	q.count++
}

func (q *datagramQueue) front() *httpDatagram {
	if q == nil || q.count == 0 {
		return nil
	}
	return &q.slots[q.head]
}

func (q *datagramQueue) pop() {
	q.head = (q.head + 1) % len(q.slots)
	q.count--
}

func (s *session) enableDatagramRequest(id uint64) {
	if s.datagramRequests == nil {
		s.datagramRequests = make(map[uint64]bool)
		s.datagrams = new(datagramQueue)
	}
	s.datagramRequests[id] = true
}

func (s *session) datagramsReady(c *quic.Conn) bool {
	return c.State() == quic.Active && s.peerDatagrams && c.PeerMaxDatagramFrameSize() != 0 &&
		c.LocalMaxDatagramFrameSize() != 0 && s.nextLocal != 0 &&
		c.StreamBytesSent(s.local[0]) >= s.settingsEnd
}

func decodeDatagram(p []byte) (uint64, []byte, error) {
	quarterID, n := readVarint(p)
	if n == 0 || quarterID > maxQuarterStreamID {
		return 0, nil, datagramError
	}
	return quarterID * 4, p[n:], nil
}

func (s *session) writeDatagram(c *quic.Conn, id uint64, p []byte) error {
	if !s.datagramsReady(c) {
		return ErrDatagramsUnavailable
	}
	if !s.datagramRequests[id] || !c.StreamSendOpen(id) {
		return quic.ErrStream
	}
	// Transport copies into its queue. Bound the scratch copy to a packet.
	if len(p) > len(s.scratch)-8 {
		return quic.ErrDatagramTooLarge
	}
	wire := appendVarint(s.scratch[:0], id/4)
	return c.WriteStreamDatagram(id, append(wire, p...))
}

func (s *session) receiveDatagrams(c *quic.Conn, headersKnown func(uint64) bool) error {
	for {
		n, ok := c.ReadDatagram1RTT(s.scratch[:])
		if !ok {
			return nil
		}
		id, data, err := decodeDatagram(s.scratch[:n])
		if err != nil {
			return err
		}
		if !c.StreamReceiveOpen(id) || headersKnown != nil && !headersKnown(id) {
			continue
		}
		if !s.datagramRequests[id] {
			if err := c.ResetStream(id, uint64(datagramError)); err != nil {
				return err
			}
			if err := c.StopStream(id, uint64(datagramError)); err != nil {
				return err
			}
			continue
		}
		if s.datagramsReady(c) {
			s.datagrams.push(id, data)
		}
	}
}

func (s *session) readDatagram() (id uint64, payload []byte, ok bool) {
	d := s.datagrams.front()
	if d == nil {
		return 0, nil, false
	}
	s.datagrams.pop()
	return d.id, append([]byte(nil), d.data[:d.size]...), true
}

func (s *session) readDatagramInto(dst []byte) (id uint64, n int, ok bool) {
	d := s.datagrams.front()
	if d == nil {
		return 0, 0, false
	}
	if len(dst) < d.size {
		return d.id, d.size, false
	}
	copy(dst, d.data[:d.size])
	s.datagrams.pop()
	return d.id, d.size, true
}

// WriteDatagram queues an HTTP Datagram on an open DATAGRAM request.
func (cl *Client) WriteDatagram(c *quic.Conn, id uint64, p []byte) error {
	return cl.session.writeDatagram(c, id, p)
}

// ReadDatagram takes the next HTTP Datagram received by Step.
func (cl *Client) ReadDatagram() (id uint64, payload []byte, ok bool) {
	return cl.session.readDatagram()
}

// WriteDatagram queues an HTTP Datagram on an open DATAGRAM request.
func (r *Responder) WriteDatagram(c *quic.Conn, id uint64, p []byte) error {
	return r.session.writeDatagram(c, id, p)
}

// ReadDatagram takes the next HTTP Datagram received by Step.
func (r *Responder) ReadDatagram() (id uint64, payload []byte, ok bool) {
	return r.session.readDatagram()
}

// ReadDatagramInto copies and consumes the next HTTP Datagram received by Step.
// If dst is too short, it returns the stream ID and required size with ok false.
func (cl *Client) ReadDatagramInto(dst []byte) (id uint64, n int, ok bool) {
	return cl.session.readDatagramInto(dst)
}

// ReadDatagramInto copies and consumes the next HTTP Datagram received by Step.
// If dst is too short, it returns the stream ID and required size with ok false.
func (r *Responder) ReadDatagramInto(dst []byte) (id uint64, n int, ok bool) {
	return r.session.readDatagramInto(dst)
}

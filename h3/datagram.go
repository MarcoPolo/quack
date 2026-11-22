package h3

import (
	"errors"

	"origin.cursor.com/marcopolo/m-quic/quic"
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
	data []byte
}

func (s *session) enableDatagramRequest(id uint64) {
	if s.datagramRequests == nil {
		s.datagramRequests = make(map[uint64]bool)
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
		if s.datagramsReady(c) && len(s.datagrams) < maxQueuedDatagrams {
			s.datagrams = append(s.datagrams, httpDatagram{id: id, data: append([]byte(nil), data...)})
		}
	}
}

func (s *session) readDatagram() (id uint64, payload []byte, ok bool) {
	if len(s.datagrams) == 0 {
		return 0, nil, false
	}
	d := s.datagrams[0]
	copy(s.datagrams, s.datagrams[1:])
	s.datagrams[len(s.datagrams)-1] = httpDatagram{}
	s.datagrams = s.datagrams[:len(s.datagrams)-1]
	return d.id, d.data, true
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

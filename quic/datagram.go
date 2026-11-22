package quic

import "errors"

const (
	maxDatagramFrameSizeParam = 0x20
	datagramFrame             = 0x30
	datagramLenFrame          = 0x31
	datagramQueueSize         = 8
)

var (
	ErrDatagramUnsupported = errors.New("quic: peer does not support DATAGRAM")
	ErrDatagramTooLarge    = errors.New("quic: DATAGRAM exceeds the peer or path limit")
	ErrDatagramQueueFull   = errors.New("quic: DATAGRAM queue full")
)

type queuedDatagram struct {
	data   []byte
	stream uint64
	early  bool
}

type datagramQueue struct {
	entries     [datagramQueueSize]queuedDatagram
	head, count int
}

func (q *datagramQueue) push(p []byte, stream uint64, early bool) bool {
	if q.count == len(q.entries) {
		return false
	}
	d := &q.entries[(q.head+q.count)%len(q.entries)]
	d.data = append(d.data[:0], p...)
	d.stream, d.early = stream, early
	q.count++
	return true
}

func (q *datagramQueue) pop() {
	q.head = (q.head + 1) % len(q.entries)
	q.count--
}

// PeerMaxDatagramFrameSize reports the peer's advertised limit in bytes.
// Zero means the peer has not advertised DATAGRAM support.
func (c *Conn) PeerMaxDatagramFrameSize() uint64 { return c.peerDatagramSize }

// LocalMaxDatagramFrameSize reports the local advertised DATAGRAM limit.
func (c *Conn) LocalMaxDatagramFrameSize() uint64 { return c.localDatagramSize }

// WriteDatagram copies one datagram into the outgoing queue for 1-RTT send.
func (c *Conn) WriteDatagram(p []byte) error {
	return c.writeDatagram(p, maxOffset+1)
}

// WriteStreamDatagram queues a QUIC datagram guarded by the stream's send
// side. If that side closes before packetization, Send drops the datagram.
func (c *Conn) WriteStreamDatagram(id uint64, p []byte) error {
	if !c.StreamSendOpen(id) {
		return ErrStream
	}
	return c.writeDatagram(p, id)
}

func (c *Conn) writeDatagram(p []byte, stream uint64) error {
	if c.close.state != Active {
		return ErrProtocol
	}
	if c.peerDatagramSize == 0 {
		return ErrDatagramUnsupported
	}
	if len(p) > c.datagramBudget() || uint64(len(p))+1 > c.peerDatagramSize {
		return ErrDatagramTooLarge
	}
	if !c.datagramOut.push(p, stream, false) {
		return ErrDatagramQueueFull
	}
	return nil
}

// ReadDatagram copies and consumes the next datagram. With no datagram it
// returns (0, false). If p is too small, it returns the required size and
// false, leaving the datagram queued. Empty datagrams return (0, true).
func (c *Conn) ReadDatagram(p []byte) (int, bool) {
	return c.readDatagram(p, true)
}

// ReadDatagram1RTT is like ReadDatagram, discarding any received 0-RTT datagrams.
func (c *Conn) ReadDatagram1RTT(p []byte) (int, bool) {
	return c.readDatagram(p, false)
}

func (c *Conn) readDatagram(p []byte, allowEarly bool) (int, bool) {
	q := &c.datagramIn
	for !allowEarly && q.count != 0 && q.entries[q.head].early {
		q.pop()
	}
	if q.count == 0 || c.close.state != Active {
		return 0, false
	}
	d := &q.entries[q.head]
	if len(p) < len(d.data) {
		return len(d.data), false
	}
	n := copy(p, d.data)
	q.pop()
	return n, true
}

// The short header carries a four-byte packet number and a 16-byte tag.
func (c *Conn) datagramBudget() int {
	return c.MaxUDPPayloadSize() - (1 + c.remoteLen + 4 + 16) - 1
}

func (c *Conn) nextDatagram() *queuedDatagram {
	q := &c.datagramOut
	for q.count != 0 {
		d := &q.entries[q.head]
		if len(d.data) <= c.datagramBudget() && (d.stream > maxOffset || c.StreamSendOpen(d.stream)) {
			return d
		}
		q.pop()
	}
	return nil
}

package h3

import "origin.cursor.com/marcopolo/m-quic/quic"

const ALPN = "h3"

const (
	controlStream = 0
	encoderStream = 2
	decoderStream = 3
)

type incomingUni struct {
	typ           uint64
	prefix        [8]byte
	n             int
	known         bool
	capacityBytes int
}

type session struct {
	server             bool
	nextLocal          int
	local              [3]uint64
	peerCritical       [3]bool
	inbound            map[uint64]*incomingUni
	frames             frameReader
	settings           bool
	peerDatagrams      bool
	settingsEnd        uint64
	datagramRequests   map[uint64]bool
	datagrams          []httpDatagram
	frameType          uint64
	metadata           []byte
	goaway, sentGoaway bool
	goawayID           uint64
	maxPushID          uint64
	scratch            [16 << 10]byte
}

func criticalIndex(typ uint64) int {
	switch typ {
	case controlStream:
		return 0
	case encoderStream:
		return 1
	case decoderStream:
		return 2
	default:
		return -1
	}
}

func (s *session) step(c *quic.Conn) error {
	if !c.Ready() || c.State() != quic.Active {
		return nil
	}
	streamTypes := [...]byte{controlStream, encoderStream, decoderStream}
	for s.nextLocal < len(streamTypes) {
		typ := streamTypes[s.nextLocal]
		id, err := c.OpenUniStream()
		if err == quic.ErrStream {
			break
		}
		if err != nil {
			return err
		}
		b := []byte{typ}
		if typ == controlStream {
			settings := []byte{1, 0, 7, 0}
			if c.LocalMaxDatagramFrameSize() != 0 {
				settings = append(settings, settingsH3Datagram, 1)
			}
			b = appendFrame(b, settingsFrame, settings)
			s.settingsEnd = uint64(len(b))
		}
		if _, err := c.Write(id, b, false); err != nil {
			return err
		}
		s.local[s.nextLocal] = id
		s.nextLocal++
	}
	for _, id := range s.local[:s.nextLocal] {
		if _, _, sending := c.StreamReset(id); sending || !c.StreamOpen(id) {
			return closedCriticalStream
		}
	}
	peerUni := uint64(3)
	if s.server {
		peerUni = 2
	}
	for id := range c.Streams() {
		if id&3 != peerUni {
			continue
		}
		if s.inbound == nil {
			s.inbound = make(map[uint64]*incomingUni)
		}
		u := s.inbound[id]
		if u == nil {
			u = new(incomingUni)
			s.inbound[id] = u
		}
		if _, reset, _ := c.StreamReset(id); reset {
			if u.known && criticalIndex(u.typ) >= 0 {
				return closedCriticalStream
			}
			delete(s.inbound, id)
			continue
		}
		for {
			n, fin := c.Read(id, s.scratch[:])
			if err := s.readUni(u, s.scratch[:n], fin); err != nil {
				return err
			}
			if fin {
				delete(s.inbound, id)
			}
			if fin || n == 0 {
				break
			}
		}
	}
	if s.peerDatagrams && c.PeerMaxDatagramFrameSize() == 0 {
		return settingsError
	}
	for id := range s.datagramRequests {
		if !c.StreamOpen(id) {
			delete(s.datagramRequests, id)
		}
	}
	return nil
}

func (s *session) readUni(u *incomingUni, b []byte, fin bool) error {
	for !u.known && len(b) != 0 {
		u.prefix[u.n] = b[0]
		u.n++
		b = b[1:]
		typ, n := readVarint(u.prefix[:u.n])
		if n == 0 {
			continue
		}
		u.typ, u.known = typ, true
		if index := criticalIndex(typ); index >= 0 {
			if s.peerCritical[index] {
				return streamCreationError
			}
			s.peerCritical[index] = true
		}
	}
	if !u.known {
		return nil
	}
	if fin && criticalIndex(u.typ) >= 0 {
		return closedCriticalStream
	}
	switch u.typ {
	case controlStream:
		return s.frames.feed(b, false, s.beginControl, s.controlPayload)
	case encoderStream:
		return u.readEncoder(b)
	case decoderStream:
		if len(b) != 0 {
			return qpackDecoderStreamError
		}
	}
	return nil
}

func (u *incomingUni) readEncoder(b []byte) error {
	for _, next := range b {
		if u.capacityBytes != 0 {
			u.capacityBytes--
			// A saturated prefix already represents at least 31.
			// Wait for the integer to end, bounded by QPACK's 62-bit range.
			if next&0x80 == 0 || u.capacityBytes == 0 {
				return qpackEncoderStreamError
			}
			continue
		}
		switch next {
		case 0x20: // Set Dynamic Table Capacity to 0.
		case 0x3f: // Set Dynamic Table Capacity with a saturated 5-bit prefix.
			u.capacityBytes = 9
		default:
			return qpackEncoderStreamError
		}
	}
	return nil
}

func (s *session) beginControl(typ, length uint64) error {
	s.frameType = typ
	if !s.settings && typ != settingsFrame {
		return missingSettings
	}
	switch typ {
	case settingsFrame:
		if s.settings {
			return frameUnexpected
		}
		if length > maxMetadata {
			return excessiveLoad
		}
	case dataFrame, headersFrame, pushPromiseFrame:
		return frameUnexpected
	case goawayFrame, cancelPushFrame, maxPushIDFrame:
		if length == 0 || length > 8 {
			return frameError
		}
		if !s.server && typ == maxPushIDFrame {
			return frameUnexpected
		}
	default:
		if reservedFrame(typ) {
			return frameUnexpected
		}
	}
	return nil
}

func (s *session) controlPayload(b []byte, done bool) error {
	switch s.frameType {
	case settingsFrame, goawayFrame, cancelPushFrame, maxPushIDFrame:
		s.metadata = append(s.metadata, b...)
	default:
		return nil
	}
	if !done {
		return nil
	}
	p := s.metadata
	s.metadata = s.metadata[:0]
	if s.frameType == settingsFrame {
		datagrams, err := parseSettings(p)
		if err != nil {
			return err
		}
		s.settings, s.peerDatagrams = true, datagrams
		return nil
	}
	id, n := readVarint(p)
	if n == 0 || n != len(p) {
		return frameError
	}
	switch s.frameType {
	case goawayFrame:
		if !s.server && id&3 != 0 || s.goaway && id > s.goawayID {
			return idError
		}
		s.goaway, s.goawayID = true, id
	case cancelPushFrame:
		return idError // This endpoint has no promised pushes.
	case maxPushIDFrame:
		if id < s.maxPushID {
			return idError
		}
		s.maxPushID = id
	}
	return nil
}

func (s *session) startClose(c *quic.Conn, id uint64) (bool, error) {
	if s.sentGoaway {
		return true, nil
	}
	if s.nextLocal == 0 {
		return false, nil
	}
	var payload [8]byte
	var frame [10]byte
	wire := appendFrame(frame[:0], goawayFrame, appendVarint(payload[:0], id))
	if c.WriteCapacity(s.local[0]) < len(wire) {
		return false, nil
	}
	if _, err := c.Write(s.local[0], wire, false); err != nil {
		return false, err
	}
	s.sentGoaway = true
	return true, nil
}

func (s *session) goawayAcknowledged(c *quic.Conn) bool {
	return s.sentGoaway && !c.StreamWritePending(s.local[0])
}

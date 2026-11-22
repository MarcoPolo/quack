package h3

import "encoding/binary"

const (
	dataFrame        = 0
	headersFrame     = 1
	cancelPushFrame  = 3
	settingsFrame    = 4
	pushPromiseFrame = 5
	goawayFrame      = 7
	maxPushIDFrame   = 0xd
	maxMetadata      = 64 << 10
)

func appendVarint(b []byte, n uint64) []byte {
	switch {
	case n < 1<<6:
		return append(b, byte(n))
	case n < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(n)|0x4000)
	case n < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(n)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(b, n|0xc000000000000000)
	}
}

func readVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 63)
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	return v, n
}

func appendFrame(b []byte, typ uint64, payload []byte) []byte {
	b = appendVarint(b, typ)
	b = appendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}

// frameReader preserves partial frame headers across reads and streams payload
// chunks to the caller. Begin is called once, even for an empty frame.
type frameReader struct {
	header [16]byte
	n      int
	left   uint64
}

func (r *frameReader) feed(b []byte, fin bool, begin func(uint64, uint64) error, payload func([]byte, bool) error) error {
	for len(b) != 0 {
		if r.left == 0 {
			r.header[r.n] = b[0]
			r.n++
			b = b[1:]
			typ, n := readVarint(r.header[:r.n])
			if n == 0 {
				continue
			}
			length, m := readVarint(r.header[n:r.n])
			if m == 0 {
				continue
			}
			r.n, r.left = 0, length
			if err := begin(typ, length); err != nil {
				return err
			}
		}
		n := min(uint64(len(b)), r.left)
		r.left -= n
		if err := payload(b[:n], r.left == 0); err != nil {
			return err
		}
		b = b[n:]
	}
	if fin && (r.n != 0 || r.left != 0) {
		return frameError
	}
	return nil
}

func reservedFrame(typ uint64) bool {
	return typ == 2 || typ == 6 || typ == 8 || typ == 9
}

const settingsH3Datagram = 0x33

func parseSettings(b []byte) (bool, error) {
	var datagrams bool
	seen := make(map[uint64]bool)
	for len(b) != 0 {
		id, n := readVarint(b)
		value, m := readVarint(b[n:])
		if n == 0 || m == 0 || seen[id] || id >= 2 && id <= 5 {
			return false, settingsError
		}
		if id == settingsH3Datagram {
			if value > 1 {
				return false, settingsError
			}
			datagrams = value == 1
		}
		seen[id] = true
		b = b[n+m:]
	}
	return datagrams, nil
}

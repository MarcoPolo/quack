package quic

import "encoding/binary"

func varint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(dst, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(dst, v|0xc000000000000000)
	}
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n uint64) []byte {
	if n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}
func (r *reader) v() uint64 {
	if len(r.b) == 0 {
		r.bad = true
		return 0
	}
	n := 1 << (r.b[0] >> 6)
	p := r.take(uint64(n))
	if p == nil {
		return 0
	}
	v := uint64(p[0] & 63)
	for _, b := range p[1:] {
		v = v<<8 | uint64(b)
	}
	return v
}

type interval struct{ start, end uint64 } // half-open
type ranges struct {
	a [256]interval
	n int
}

func (s *ranges) add(start, end uint64) bool {
	if start >= end {
		return true
	}
	i := 0
	for i < s.n && s.a[i].end < start {
		i++
	}
	j := i
	for j < s.n && s.a[j].start <= end {
		start = min(start, s.a[j].start)
		end = max(end, s.a[j].end)
		j++
	}
	if i == j && s.n == len(s.a) {
		return false
	}
	copy(s.a[i+1:], s.a[j:s.n])
	s.n += 1 - (j - i)
	s.a[i] = interval{start, end}
	return true
}
func (s *ranges) contains(v uint64) bool {
	for i := s.n - 1; i >= 0; i-- {
		p := s.a[i]
		if v >= p.start {
			return v < p.end
		}
	}
	return false
}
func (s *ranges) contiguous() uint64 {
	if s.n > 0 && s.a[0].start == 0 {
		return s.a[0].end
	}
	return 0
}

func (s *ranges) discardBefore(floor uint64) {
	i := 0
	for i < s.n && s.a[i].end <= floor {
		i++
	}
	if i < s.n {
		s.a[i].start = max(s.a[i].start, floor)
	}
	s.n = copy(s.a[:], s.a[i:s.n])
}

package h3

import (
	"math"

	"golang.org/x/net/http2/hpack"
)

type field struct{ name, value string }

func appendInt(b []byte, first byte, prefix uint, n uint64) []byte {
	mask := byte(1<<prefix - 1)
	if n < uint64(mask) {
		return append(b, first|byte(n))
	}
	b = append(b, first|mask)
	for n -= uint64(mask); n >= 128; n >>= 7 {
		b = append(b, byte(n&127)|128)
	}
	return append(b, byte(n))
}

func encodeFields(b []byte, fields ...field) []byte {
	b = append(b, 0, 0)
	for _, f := range fields {
		name, exact := -1, -1
		for i, entry := range staticTable {
			if f == entry {
				exact = i
				break
			}
			if name == -1 && f.name == entry.name {
				name = i
			}
		}
		switch {
		case exact >= 0:
			b = appendInt(b, 0xc0, 6, uint64(exact))
			continue
		case name >= 0:
			b = appendInt(b, 0x50, 4, uint64(name))
		default:
			b = appendInt(b, 0x20, 3, uint64(len(f.name)))
			b = append(b, f.name...)
		}
		b = appendInt(b, 0, 7, uint64(len(f.value)))
		b = append(b, f.value...)
	}
	return b
}

type fieldReader struct {
	b   []byte
	bad bool
}

func (r *fieldReader) integer(prefix uint) uint64 {
	if len(r.b) == 0 {
		r.bad = true
		return 0
	}
	mask := byte(1<<prefix - 1)
	n := uint64(r.b[0] & mask)
	r.b = r.b[1:]
	if n < uint64(mask) {
		return n
	}
	for shift := uint(0); len(r.b) != 0 && shift < 64; shift += 7 {
		next := r.b[0]
		r.b = r.b[1:]
		part := uint64(next & 127)
		if part > (math.MaxUint64-n)>>shift {
			break
		}
		n += part << shift
		if next&128 == 0 {
			return n
		}
	}
	r.bad = true
	return 0
}

func (r *fieldReader) literal(prefix uint) string {
	if len(r.b) == 0 {
		r.bad = true
		return ""
	}
	huffman := r.b[0]&(1<<prefix) != 0
	n := r.integer(prefix)
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return ""
	}
	p := r.b[:n]
	r.b = r.b[n:]
	if !huffman {
		return string(p)
	}
	s, err := hpack.HuffmanDecodeToString(p)
	r.bad = err != nil
	return s
}

func decodeFields(b []byte) ([]field, error) {
	r := fieldReader{b: b}
	if r.integer(8) != 0 || len(r.b) == 0 || r.b[0]&128 != 0 || r.integer(7) != 0 || r.bad {
		return nil, qpackDecompressionFailed
	}
	var fields []field
	for len(r.b) != 0 {
		first := r.b[0]
		var f field
		switch {
		case first&0xc0 == 0xc0:
			i := r.integer(6)
			if i >= uint64(len(staticTable)) {
				return nil, qpackDecompressionFailed
			}
			f = staticTable[i]
		case first&0xd0 == 0x50:
			i := r.integer(4)
			if i >= uint64(len(staticTable)) {
				return nil, qpackDecompressionFailed
			}
			f = field{staticTable[i].name, r.literal(7)}
		case first&0xe0 == 0x20:
			f = field{r.literal(3), r.literal(7)}
		default:
			return nil, qpackDecompressionFailed
		}
		if r.bad {
			return nil, qpackDecompressionFailed
		}
		fields = append(fields, f)
	}
	return fields, nil
}

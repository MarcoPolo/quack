package quic

import "math/bits"

// Keep the CRYPTO offsets of packets that have already left the sent queue
// so an ACK received after a loss can still retire their bytes. A span may
// cover gaps between frames whose bytes were already acknowledged.
type cryptoSpan struct {
	offset, length uint16
}

// A bitmap covers the entire CRYPTO buffer, including gaps left when PTO
// re-packetizes fragments at different offsets.
type cryptoOffsets [cryptoLimit / 64]uint64

func (b *cryptoOffsets) update(start, end uint64, set bool) {
	for start < end {
		bit := start % 64
		n := min(64-bit, end-start)
		mask := (^uint64(0) >> (64 - n)) << bit
		if set {
			b[start/64] |= mask
		} else {
			b[start/64] &^= mask
		}
		start += n
	}
}

func (b *cryptoOffsets) next(start, end uint64, set bool) uint64 {
	for start < end {
		word := b[start/64]
		if !set {
			word = ^word
		}
		bit := start % 64
		if tail := word >> bit; tail != 0 {
			return min(end, start+uint64(bits.TrailingZeros64(tail)))
		}
		start += 64 - bit
	}
	return end
}

func (s *space) hasPendingCrypto() bool {
	return s.cryptoPendingFrom < s.cryptoWrite
}

func (s *space) writeCrypto(data []byte) {
	start := s.cryptoWrite
	s.cryptoWrite += uint64(copy(s.cryptoOut[start:], data))
	s.cryptoUnacked.update(start, s.cryptoWrite, true)
	s.cryptoPending.update(start, s.cryptoWrite, true)
}

func (s *space) acknowledgeCrypto(offset, length uint64) {
	end := offset + length
	s.cryptoUnacked.update(offset, end, false)
	s.clearPendingCrypto(offset, end)
}

func (s *space) clearPendingCrypto(start, end uint64) {
	s.cryptoPending.update(start, end, false)
	if start <= s.cryptoPendingFrom && s.cryptoPendingFrom < end {
		s.cryptoPendingFrom = s.cryptoPending.next(end, s.cryptoWrite, true)
	}
}

func (s *space) retryCrypto(offset, length uint64) {
	end := offset + length
	start := s.cryptoUnacked.next(offset, end, true)
	for start < end {
		stop := s.cryptoUnacked.next(start, end, false)
		s.cryptoPending.update(start, stop, true)
		s.cryptoPendingFrom = min(s.cryptoPendingFrom, start)
		start = s.cryptoUnacked.next(stop, end, true)
	}
}

func (s *space) coversUnackedCrypto(span cryptoSpan) bool {
	start := uint64(span.offset)
	end := start + uint64(span.length)
	return span.length != 0 && s.cryptoUnacked.next(0, s.cryptoWrite, true) == start &&
		s.cryptoUnacked.next(end, s.cryptoWrite, true) == s.cryptoWrite
}

func (s *space) nextCrypto(probing bool, budget int) segment {
	from, offsets := s.cryptoPendingFrom, &s.cryptoPending
	if probing {
		from = s.cryptoUnacked.next(s.cryptoProbeFrom, s.cryptoWrite, true)
		offsets = &s.cryptoUnacked
		// A CRYPTO frame carries its type, offset and length before its
		// data. The configured MTU bounds the length field to two bytes.
		var offset [8]byte
		budget -= 1 + len(varint(offset[:0], from))
		if budget >= 66 {
			budget -= 2
		} else {
			budget = min(budget-1, 63)
		}
	}
	if from >= s.cryptoWrite || budget <= 0 {
		return segment{}
	}
	end := offsets.next(from, min(s.cryptoWrite, from+uint64(budget)), false)
	s.clearPendingCrypto(from, end)
	if probing {
		s.cryptoProbeFrom = end
	}
	return segment{kind: 6, offset: from, length: uint16(end - from)}
}

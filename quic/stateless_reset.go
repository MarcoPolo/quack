package quic

import (
	"crypto/sha256"
	"io"
)

// statelessResetToken computes HMAC-SHA256 for a 32-byte key and a CID
// of at most 20 bytes. Fixed buffers keep the stateless send path allocation-free.
func statelessResetToken(key [32]byte, cid []byte) [resetTokenLen]byte {
	var inner [sha256.BlockSize + 20]byte
	var outer [sha256.BlockSize + sha256.Size]byte
	copy(inner[:], key[:])
	copy(outer[:], key[:])
	for i := range sha256.BlockSize {
		inner[i] ^= 0x36
		outer[i] ^= 0x5c
	}
	copy(inner[sha256.BlockSize:], cid)
	sum := sha256.Sum256(inner[:sha256.BlockSize+len(cid)])
	copy(outer[sha256.BlockSize:], sum[:])
	tag := sha256.Sum256(outer[:])
	return [resetTokenLen]byte(tag[:])
}

func (e *Endpoint) queueStatelessReset(d AddressedDatagram) {
	if len(d.Data) <= minStatelessResetSize || d.Data[0]&0xc0 != 0x40 ||
		e.statelessCount == len(e.stateless) || !d.Addr.IsValid() {
		return
	}
	// Keep the response small and strictly shrink each step of a reset loop.
	const resetSize = 43
	n := min(len(d.Data)-1, resetSize)
	v := &e.stateless[e.statelessCount]
	prefix := v.data[:n-resetTokenLen]
	if _, err := io.ReadFull(e.config.Random, prefix); err != nil {
		return
	}
	prefix[0] = prefix[0]&0x3f | 0x40
	token := statelessResetToken(e.config.StatelessResetKey, d.Data[1:1+endpointCIDLen])
	copy(v.data[len(prefix):n], token[:])
	v.length, v.addr = n, d.Addr
	e.statelessCount++
}

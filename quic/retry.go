package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"net/netip"
)

var retryKey = [16]byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
var retryNonce = [12]byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}

func retryTag(original, packet []byte) []byte {
	key, nonce := retryKey, retryNonce
	if binary.BigEndian.Uint32(packet[1:5]) == Version2 {
		key = [16]byte{0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92}
		nonce = [12]byte{0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a}
	}
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	pseudo := append([]byte{byte(len(original))}, original...)
	pseudo = append(pseudo, packet...)
	return aead.Seal(nil, nonce[:], nil, pseudo)
}

func (c *Conn) receiveRetry(b, dst, src []byte, off int) error {
	if c.server || c.gotRemote || c.retryLen != 0 || len(src) == 0 ||
		equalCID(src, c.original[:c.originalLen]) || !equalCID(dst, c.LocalID()) ||
		len(b) <= off+16 || len(b)-off-16 > len(c.retryToken) {
		return nil
	}
	body, tag := b[:len(b)-16], b[len(b)-16:]
	if subtle.ConstantTimeCompare(tag, retryTag(c.original[:c.originalLen], body)) != 1 {
		return nil
	}
	c.versions.restartConfig = nil
	c.retryLen = copy(c.retryID[:], src)
	c.versions.alternateRX = packetKey{}
	if err := c.setInitialKeys(c.versions.original); err != nil {
		return err
	}
	s := &c.spaces[0]
	c.remoteLen = copy(c.remote[:], src)
	c.retryTokenLen = copy(c.retryToken[:], body[off:])
	for _, p := range s.sent[:s.active] {
		c.inFlight -= p.size
	}
	s.active, s.retries = 0, 0
	s.cryptoUnacked.update(0, s.cryptoWrite, true)
	s.cryptoPending = s.cryptoUnacked
	s.cryptoPendingFrom, s.cryptoProbeFrom = 0, 0
	s.historyFloor, s.largestAck = s.next, s.next
	s.reportedCE = 0
	s.reordering = reorderingThresholds{}
	c.ptoCount, c.probes = 0, [3]uint8{}
	c.antiDeadlockStart = c.now
	c.srtt, c.rttvar, c.minRTT, c.latestRTT = 0, 0, 0, 0
	c.cwnd = initialCwnd(c.PLPMTU())
	c.undo.event = 0
	c.ssthresh, c.recoveryStart, c.cubicEpoch = 1<<30, -1, -1
	c.cubicPrior, c.cubicMax, c.cubicOrigin, c.cubicK, c.cubicCredit, c.renoWindow = 0, 0, 0, 0, 0, 0
	if c.early.aead != nil {
		c.rewindEarly()
	}
	return nil
}

const retryLifetime = Time(10e9)

func retryMAC(key []byte, addr netip.AddrPort, dst, src, token []byte, version uint32) []byte {
	mac := hmac.New(sha256.New, key)
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], version)
	mac.Write(v[:])
	ip := addr.Addr().As16()
	mac.Write(ip[:])
	mac.Write(binary.BigEndian.AppendUint16(nil, addr.Port()))
	mac.Write([]byte{byte(len(dst)), byte(len(src))})
	mac.Write(dst)
	mac.Write(src)
	mac.Write(token)
	return mac.Sum(nil)
}

func (e *Endpoint) queueRetry(now Time, d AddressedDatagram, dst, src []byte) {
	if e.statelessCount == len(e.stateless) {
		return
	}
	var random [1 + endpointCIDLen]byte
	if _, err := io.ReadFull(e.config.Random, random[:]); err != nil {
		return
	}
	retryID := random[1:]
	version := binary.BigEndian.Uint32(d.Data[1:5])
	p := binary.BigEndian.AppendUint32([]byte{longFirst(3, random[0]&0xf, version)}, version)
	p = append(p, byte(len(src)))
	p = append(p, src...)
	p = append(p, byte(len(retryID)))
	p = append(p, retryID...)
	token := binary.BigEndian.AppendUint64(nil, uint64(now))
	token = append(token, dst...)
	p = append(p, token...)
	p = append(p, retryMAC(e.retryKey[:], d.Addr, retryID, src, token, version)...)
	p = append(p, retryTag(dst, p)...)
	v := &e.stateless[e.statelessCount]
	v.length, v.addr = copy(v.data[:], p), d.Addr
	e.statelessCount++
}

func (e *Endpoint) validateRetry(now Time, addr netip.AddrPort, dst, src, token []byte, version uint32) []byte {
	if len(dst) != endpointCIDLen || len(token) < 8+8+sha256.Size || len(token) > 8+20+sha256.Size {
		return nil
	}
	body, tag := token[:len(token)-sha256.Size], token[len(token)-sha256.Size:]
	if issued := Time(binary.BigEndian.Uint64(body)); issued < 0 || issued > now || now-issued > retryLifetime {
		return nil
	}
	if !hmac.Equal(tag, retryMAC(e.retryKey[:], addr, dst, src, body, version)) {
		return nil
	}
	return body[8:]
}

func (c *Conn) initialDestination() []byte {
	if c.retryLen != 0 {
		return c.retryID[:c.retryLen]
	}
	return c.original[:c.originalLen]
}

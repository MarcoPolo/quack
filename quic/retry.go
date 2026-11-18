package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/netip"
)

var retryKey = [16]byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
var retryNonce = [12]byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}

func retryTag(original, packet []byte) []byte {
	block, _ := aes.NewCipher(retryKey[:])
	aead, _ := cipher.NewGCM(block)
	pseudo := append([]byte{byte(len(original))}, original...)
	pseudo = append(pseudo, packet...)
	return aead.Seal(nil, retryNonce[:], nil, pseudo)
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
	client, server := initialSecrets(src)
	s := &c.spaces[0]
	if err := s.tx.init(tls.TLS_AES_128_GCM_SHA256, client); err != nil {
		return err
	}
	if err := s.rx.init(tls.TLS_AES_128_GCM_SHA256, server); err != nil {
		return err
	}
	c.retryLen = copy(c.retryID[:], src)
	c.remoteLen = copy(c.remote[:], src)
	c.retryTokenLen = copy(c.retryToken[:], body[off:])
	for _, p := range s.sent[:s.active] {
		c.inFlight -= p.size
	}
	s.active, s.retries, s.cryptoSent = 0, 0, 0
	s.historyFloor, s.largestAck = s.next, s.next
	c.ptoCount, c.probe = 0, 0
	c.srtt, c.rttvar, c.minRTT, c.latestRTT = 0, 0, 0, 0
	c.cwnd = initialCwnd(c.udpPayload)
	c.ssthresh, c.recoveryStart, c.cubicEpoch = 1<<30, -1, -1
	c.cubicPrior, c.cubicMax, c.cubicOrigin, c.cubicK, c.cubicCredit, c.renoWindow = 0, 0, 0, 0, 0, 0
	if c.early.aead != nil {
		c.rewindEarly()
	}
	return nil
}

const retryLifetime = Time(10e9)

func retryMAC(key []byte, addr netip.AddrPort, dst, src, token []byte) []byte {
	mac := hmac.New(sha256.New, key)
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
	p := []byte{0xf0 | random[0]&0xf, 0, 0, 0, 1, byte(len(src))}
	p = append(p, src...)
	p = append(p, byte(len(retryID)))
	p = append(p, retryID...)
	token := binary.BigEndian.AppendUint64(nil, uint64(now))
	token = append(token, dst...)
	p = append(p, token...)
	p = append(p, retryMAC(e.retryKey[:], d.Addr, retryID, src, token)...)
	p = append(p, retryTag(dst, p)...)
	v := &e.stateless[e.statelessCount]
	v.length, v.addr = copy(v.data[:], p), d.Addr
	e.statelessCount++
}

func (e *Endpoint) validateRetry(now Time, addr netip.AddrPort, dst, src, token []byte) []byte {
	if len(dst) != endpointCIDLen || len(token) < 8+8+sha256.Size || len(token) > 8+20+sha256.Size {
		return nil
	}
	body, tag := token[:len(token)-sha256.Size], token[len(token)-sha256.Size:]
	if issued := Time(binary.BigEndian.Uint64(body)); issued < 0 || issued > now || now-issued > retryLifetime {
		return nil
	}
	if !hmac.Equal(tag, retryMAC(e.retryKey[:], addr, dst, src, body)) {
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

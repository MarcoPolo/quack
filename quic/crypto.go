package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"hash"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

type packetKey struct {
	version uint32
	secret  [48]byte
	suite   uint16
	aead    cipher.AEAD
	hp      cipher.Block
	chacha  [32]byte
	iv      [12]byte

	sealed, sealLimit, updateAt uint64
	// Interface calls require addressable scratch. Keeping it with the key
	// also keeps it off the per-packet allocation path.
	nonce [12]byte
	mask  [16]byte
}

// RFC 9001 §5.3 and §6.6. Use a conservative confidentiality limit for ChaCha20.
const aeadUpdateMargin = 1 << 16

func aeadLimits(suite uint16) (confidentiality, integrity uint64) {
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		return 1 << 36, 1 << 36
	}
	return 1 << 23, 1 << 52
}

func (c *Conn) checkIntegrityLimit(suite uint16) error {
	_, limit := aeadLimits(suite)
	// Keep the tightest limit across all read keys used by the connection.
	if c.integrityLimit == 0 || limit < c.integrityLimit {
		c.integrityLimit = limit
	}
	if c.authFailures >= c.integrityLimit {
		return errAEADLimit
	}
	return nil
}

func expand(h func() hash.Hash, secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len(label)+6))
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, 0)
	out, err := hkdf.Expand(h, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}
func (k *packetKey) init(suite uint16, secret []byte) error {
	return k.initVersion(suite, secret, Version1)
}

func (k *packetKey) initVersion(suite uint16, secret []byte, version uint32) error {
	k.suite, k.version = suite, version
	k.sealed = 0
	k.sealLimit, _ = aeadLimits(suite)
	k.updateAt = k.sealLimit - aeadUpdateMargin
	copy(k.secret[:], secret)
	h := sha256.New
	n := 16
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		h = sha512.New384
		n = 32
	}
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		n = 32
	}
	prefix := keyLabelPrefix(version)
	key := expand(h, secret, prefix+" key", n)
	hp := expand(h, secret, prefix+" hp", n)
	copy(k.iv[:], expand(h, secret, prefix+" iv", 12))
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		copy(k.chacha[:], hp)
		var err error
		k.aead, err = chacha20poly1305.New(key)
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	k.aead, err = cipher.NewGCM(block)
	if err != nil {
		return err
	}
	k.hp, err = aes.NewCipher(hp)
	return err
}
func (k *packetKey) headerMask(sample []byte) []byte {
	if k.hp != nil {
		k.hp.Encrypt(k.mask[:], sample)
		return k.mask[:]
	}
	c, err := chacha20.NewUnauthenticatedCipher(k.chacha[:], sample[4:16])
	if err != nil {
		panic(err)
	}
	c.SetCounter(binary.LittleEndian.Uint32(sample))
	clear(k.mask[:])
	c.XORKeyStream(k.mask[:], k.mask[:])
	return k.mask[:]
}
func (k *packetKey) packetNonce(pn uint64) []byte {
	k.nonce = k.iv
	binary.BigEndian.PutUint64(k.nonce[4:], binary.BigEndian.Uint64(k.iv[4:])^pn)
	return k.nonce[:]
}
func initialSecretsVersion(cid []byte, version uint32) (client, server []byte) {
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	if version == Version2 {
		salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
	}
	secret, err := hkdf.Extract(sha256.New, cid, salt)
	if err != nil {
		panic(err)
	}
	return expand(sha256.New, secret, "client in", 32), expand(sha256.New, secret, "server in", 32)
}
func decodePN(expected, truncated uint64, bits uint) uint64 {
	window := uint64(1) << bits
	pn := (expected & ^(window - 1)) | truncated
	if pn+window/2 <= expected && pn+window < 1<<62 {
		return pn + window
	}
	if pn > expected+window/2 && pn >= window {
		return pn - window
	}
	return pn
}

func (k *packetKey) next(dst *packetKey) error {
	h := sha256.New
	n := 32
	if k.suite == tls.TLS_AES_256_GCM_SHA384 {
		h = sha512.New384
		n = 48
	}
	if err := dst.initVersion(k.suite, expand(h, k.secret[:n], keyLabelPrefix(k.version)+" ku", n), k.version); err != nil {
		return err
	}
	// Header protection remains constant across 1-RTT key phases.
	dst.hp, dst.chacha = k.hp, k.chacha
	return nil
}

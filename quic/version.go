package quic

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
)

const (
	Version1 uint32 = 1
	Version2 uint32 = 0x6b3343cf

	versionInformation = 0x11
)

var errVersionNegotiation = errors.New("quic: invalid version information")

type versionState struct {
	original, current uint32
	enabled           bool
	alternateRX       packetKey
}

// Version returns the version currently in use.
func (c *Conn) Version() uint32 { return c.versions.current }

// RetryReceived reports that the client accepted a Retry packet.
func (c *Conn) RetryReceived() bool { return !c.server && c.retryLen != 0 }

// RetryValidated reports that the server admitted the client using a Retry token.
func (c *Conn) RetryValidated() bool { return c.server && c.retryLen != 0 }

func supportsVersion(v uint32, v2 bool) bool {
	return v == Version1 || v2 && v == Version2
}

func packetKind(first byte, version uint32) byte {
	kind := (first >> 4) & 3
	if version == Version2 {
		kind = (kind - 1) & 3
	}
	return kind
}

func longFirst(kind, low byte, version uint32) byte {
	if version == Version2 {
		kind = (kind + 1) & 3
	}
	return 0xc0 | kind<<4 | low
}

func keyLabelPrefix(v uint32) string {
	if v == Version2 {
		return "quicv2"
	}
	return "quic"
}

func (c *Conn) setInitialKeys(version uint32) error {
	client, server := initialSecretsVersion(c.initialDestination(), version)
	if c.server {
		client, server = server, client
	}
	s := &c.spaces[0]
	if err := s.tx.initVersion(tls.TLS_AES_128_GCM_SHA256, client, version); err != nil {
		return err
	}
	return s.rx.initVersion(tls.TLS_AES_128_GCM_SHA256, server, version)
}

func (c *Conn) appendVersionInformation(p []byte) []byte {
	if !c.versions.enabled {
		return p
	}
	p = append(p, versionInformation, 12)
	p = binary.BigEndian.AppendUint32(p, c.versions.current)
	p = binary.BigEndian.AppendUint32(p, Version2)
	return binary.BigEndian.AppendUint32(p, Version1)
}

func (c *Conn) peerVersionInformation(data []byte) error {
	v := &c.versions
	if len(data) < 4 || len(data)%4 != 0 || binary.BigEndian.Uint32(data) != v.current {
		return errVersionNegotiation
	}
	hasOriginal, hasV2 := false, false
	for data = data[4:]; len(data) != 0; data = data[4:] {
		version := binary.BigEndian.Uint32(data)
		if version == 0 {
			return errVersionNegotiation
		}
		hasOriginal = hasOriginal || version == v.original
		hasV2 = hasV2 || version == Version2
	}
	if c.server {
		if !hasOriginal {
			return errVersionNegotiation
		}
		if v.current == Version1 && hasV2 {
			v.alternateRX = c.spaces[0].rx
			if err := c.setInitialKeys(Version2); err != nil {
				return err
			}
			v.current = Version2
		}
	}
	return nil
}

func (c *Conn) alternateInitialKey(version uint32) (*packetKey, error) {
	v := &c.versions
	if c.server {
		if version == v.original && v.alternateRX.aead != nil {
			return &v.alternateRX, nil
		}
		return nil, nil
	}
	if !v.enabled || v.current != v.original || c.spaces[0].cryptoRanges.n != 0 || c.spaces[0].discarded {
		return nil, nil
	}
	if v.alternateRX.aead == nil {
		_, secret := initialSecretsVersion(c.initialDestination(), version)
		if err := v.alternateRX.initVersion(tls.TLS_AES_128_GCM_SHA256, secret, version); err != nil {
			return nil, err
		}
	}
	return &v.alternateRX, nil
}

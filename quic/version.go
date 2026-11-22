package quic

import (
	"crypto/tls"
	"encoding/binary"

	"golang.org/x/crypto/cryptobyte"
)

const (
	Version1 uint32 = 1
	Version2 uint32 = 0x6b3343cf

	versionInformation = 0x11
)

type versionState struct {
	original, current      uint32
	previous               uint32 // Version attempted before a Version Negotiation packet.
	restartConfig          *Config
	enabled                bool
	peerParametersReceived bool
	alternateRX            packetKey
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

func isVersionNegotiation(b []byte) bool {
	return len(b) >= 5 && b[0]&0x80 != 0 && binary.BigEndian.Uint32(b[1:5]) == 0
}

func (c *Conn) receiveVersionNegotiation(b []byte) error {
	v := &c.versions
	// RFC 9000 §6.2 and RFC 9368 §4. A valid server Initial sets gotRemote.
	if c.server || c.close.state != Active || c.ready || c.gotRemote || c.retryLen != 0 ||
		v.previous != 0 || c.spaces[0].next == 0 {
		return nil
	}
	off, dst, src, ok := longHeaderIDs(b)
	if !ok || !equalCID(dst, c.LocalID()) || !equalCID(src, c.original[:c.originalLen]) {
		return nil
	}
	versions := b[off:]
	if len(versions) == 0 || len(versions)%4 != 0 {
		return nil
	}
	var alternate uint32
	for ; len(versions) != 0; versions = versions[4:] {
		version := binary.BigEndian.Uint32(versions)
		if version == v.current {
			return nil
		}
		if supportsVersion(version, v.enabled) {
			alternate = version
		}
	}
	if alternate == 0 {
		return errVersionNegotiation
	}
	return c.restartVersion(alternate)
}

func (c *Conn) restartVersion(version uint32) error {
	previous, peer, nextBidi := c.Version(), c.path.peer, c.nextBidi
	authFailures, integrityLimit := c.authFailures, c.integrityLimit
	cfg := *c.versions.restartConfig
	cfg.MaxUDPPayloadSize = c.udpPayload
	cfg.PathUDPPayloadLimit = c.mtu.route
	// Keep queued application writes and replay them after the new handshake.
	cfg.AllowEarlyData = false
	streams := c.streams[:c.StreamSlots()]
	var inline [MaxConcurrentStreams]stream
	if len(streams) <= len(inline) {
		copy(inline[:], streams)
		streams = inline[:len(streams)]
	}
	c.tls.Close()
	if err := c.initConn(cfg, nil, nil, false, 0, nil, version); err != nil {
		return err
	}
	c.versions.previous = previous
	c.path.peer, c.nextBidi = peer, nextBidi
	c.authFailures, c.integrityLimit = authFailures, integrityLimit
	copy(c.streams, streams)
	for i := range c.streams {
		c.streams[i].sent, c.streams[i].finSent = 0, false
	}
	c.setTime(c.now)
	return nil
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
	chosen := v.current
	if c.server {
		chosen = v.original
	}
	parseError := errVersionNegotiation
	if v.current == Version1 {
		parseError = errTransportParameter
	}
	if len(data) < 4 || len(data)%4 != 0 {
		return parseError
	}
	peerChosen := binary.BigEndian.Uint32(data)
	if peerChosen == 0 {
		return parseError
	}
	hasChosen, hasV2 := false, false
	hasPrevious := v.previous != 0 && (peerChosen == v.previous || len(data) == 4)
	for data = data[4:]; len(data) != 0; data = data[4:] {
		version := binary.BigEndian.Uint32(data)
		if version == 0 {
			return parseError
		}
		hasChosen = hasChosen || version == peerChosen
		hasV2 = hasV2 || version == Version2
		hasPrevious = hasPrevious || version == v.previous
	}
	if peerChosen != chosen {
		return errVersionNegotiation
	}
	if c.server && !hasChosen {
		return parseError
	}
	// Reject a restart if TLS shows that the server still supports the
	// version we originally tried (RFC 9368 §4).
	if hasPrevious {
		return errVersionNegotiation
	}
	if c.server {
		if v.current != v.original && !hasV2 {
			return errVersionNegotiation
		}
		// The first server CRYPTO commits the version, including when TLS
		// emitted a HelloRetryRequest before reporting transport parameters.
		if v.current == Version1 && hasV2 && c.spaces[0].cryptoWrite == 0 {
			v.alternateRX = c.spaces[0].rx
			if err := c.setInitialKeys(Version2); err != nil {
				return err
			}
			v.current = Version2
		}
	}
	return nil
}

// negotiateBeforeHelloRetry reads the first ClientHello's version information
// when crypto/tls emits HelloRetryRequest before QUICTransportParameters. TLS
// still processes the ClientHello and reports the peer parameters normally.
func (c *Conn) negotiateBeforeHelloRetry(hello cryptobyte.String) error {
	var typ uint8
	var body, field, extensions cryptobyte.String
	if !hello.ReadUint8(&typ) || typ != 1 || !hello.ReadUint24LengthPrefixed(&body) ||
		!body.Skip(2+32) || !body.ReadUint8LengthPrefixed(&field) ||
		!body.ReadUint16LengthPrefixed(&field) || !body.ReadUint8LengthPrefixed(&field) ||
		!body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
		return ErrProtocol
	}
	for !extensions.Empty() {
		var id uint16
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&field) {
			return ErrProtocol
		}
		if id == 57 { // TLS quic_transport_parameters
			r := reader{b: field}
			var info []byte
			var found bool
			for len(r.b) != 0 && !r.bad {
				param := r.v()
				data := r.take(r.v())
				if param == versionInformation {
					if found {
						return errVersionNegotiation
					}
					info, found = data, true
				}
			}
			if r.bad {
				return errTransportParameter
			}
			if found {
				return c.peerVersionInformation(info)
			}
			return nil
		}
	}
	return tls.AlertError(109) // missing_extension
}

func (c *Conn) alternateInitialKey(version uint32) (*packetKey, error) {
	v := &c.versions
	if c.server {
		if version == v.original && v.alternateRX.aead != nil {
			return &v.alternateRX, nil
		}
		return nil, nil
	}
	if !v.enabled || version != Version2 || v.current != Version1 || c.spaces[0].cryptoRanges.n != 0 || c.spaces[0].discarded {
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

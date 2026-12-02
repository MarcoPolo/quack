package h3

import (
	"bytes"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

// ConfigureServerSessions installs HTTP/3's ticket settings policy. Call it
// after setting MaxDatagramFrameSize and before creating the QUIC server.
func ConfigureServerSessions(cfg *quic.Config) {
	cfg.SessionSettings = serverSettings{datagrams: cfg.MaxDatagramFrameSize != 0, fallback: cfg.SessionSettings}
}

type serverSettings struct {
	datagrams bool
	fallback  quic.SessionSettings
}

func appendSettings(b []byte, datagrams bool) []byte {
	b = append(b, 1, 0, 7, 0) // QPACK table capacity and blocked streams.
	if datagrams {
		b = append(b, settingsH3Datagram, 1)
	}
	return b
}

var settingsTicketPrefix = []byte("h3 settings v1\x00")

func (s serverSettings) TicketSettings(protocol string) []byte {
	if protocol == ALPN {
		return appendSettings(bytes.Clone(settingsTicketPrefix), s.datagrams)
	}
	if s.fallback != nil {
		return s.fallback.TicketSettings(protocol)
	}
	return nil
}

func (s serverSettings) PermitsEarlyData(protocol string, extra [][]byte) bool {
	if protocol != ALPN {
		return s.fallback == nil || s.fallback.PermitsEarlyData(protocol, extra)
	}
	// These payloads contain the full settings advertised by this version.
	// Unknown payloads require a 1-RTT exchange of SETTINGS.
	for _, item := range extra {
		if old, ok := bytes.CutPrefix(item, settingsTicketPrefix); ok {
			return bytes.Equal(old, appendSettings(nil, false)) || bytes.Equal(old, appendSettings(nil, s.datagrams))
		}
	}
	return false
}

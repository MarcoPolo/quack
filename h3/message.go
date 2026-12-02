package h3

import (
	"io"
	"strconv"
	"strings"
)

type message struct {
	frames                       frameReader
	request, acceptRequestBody   bool
	early                        bool
	frameType                    uint64
	metadata                     []byte
	path, method, authority      string
	status                       int
	headers, trailers, hasLength bool
	body, length                 uint64
}

func (m *message) rejectEarly() bool {
	return m.early && m.headers && m.method != "GET" && m.method != "HEAD"
}

func (m *message) begin(typ, length uint64) error {
	m.frameType = typ
	switch typ {
	case headersFrame:
		if m.trailers {
			return frameUnexpected
		}
		if length > maxMetadata {
			return excessiveLoad
		}
	case dataFrame:
		if !m.headers || m.trailers {
			return frameUnexpected
		}
		if m.request && !m.acceptRequestBody && !m.rejectEarly() && length != 0 {
			return messageError
		}
		if m.hasLength && length > m.length-m.body {
			return messageError
		}
	case settingsFrame, goawayFrame, cancelPushFrame, maxPushIDFrame:
		return frameUnexpected
	case pushPromiseFrame:
		if m.request {
			return frameUnexpected
		}
		return idError // No MAX_PUSH_ID has been sent.
	default:
		if reservedFrame(typ) {
			return frameUnexpected
		}
	}
	return nil
}

func (m *message) feed(b []byte, fin bool, dst io.Writer) error {
	err := m.frames.feed(b, fin, m.begin, func(p []byte, done bool) error {
		switch m.frameType {
		case headersFrame:
			m.metadata = append(m.metadata, p...)
			if done {
				err := m.decodeHeaders()
				m.metadata = m.metadata[:0]
				return err
			}
		case dataFrame:
			m.body += uint64(len(p))
			if len(p) > 0 && dst != nil && m.status == 200 {
				n, err := dst.Write(p)
				if err != nil {
					return err
				}
				if n != len(p) {
					return io.ErrShortWrite
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if fin {
		if !m.headers {
			if m.request {
				return requestIncomplete
			}
			return messageError
		}
		if m.hasLength && m.body != m.length {
			return messageError
		}
	}
	return nil
}

func (m *message) decodeHeaders() error {
	fields, err := decodeFields(m.metadata)
	if err != nil {
		return err
	}
	pseudo := make(map[string]string)
	regular := false
	hasLength := false
	var length uint64
	for _, f := range fields {
		if !validFieldValue(f.value) || strings.Trim(f.value, " \t") != f.value {
			return messageError
		}
		if strings.HasPrefix(f.name, ":") {
			if regular || m.headers || f.value == "" {
				return messageError
			}
			if _, duplicate := pseudo[f.name]; duplicate {
				return messageError
			}
			pseudo[f.name] = f.value
			continue
		}
		regular = true
		if !validToken(f.name) || strings.ToLower(f.name) != f.name {
			return messageError
		}
		switch f.name {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
			return messageError
		case "te":
			if !m.request || !strings.EqualFold(f.value, "trailers") {
				return messageError
			}
		case "content-length":
			n, err := strconv.ParseUint(f.value, 10, 63)
			if err != nil || m.headers || hasLength && n != length {
				return messageError
			}
			hasLength, length = true, n
		}
	}
	if m.headers {
		m.trailers = true
		return nil
	}
	if m.request {
		m.path, m.method, m.authority = pseudo[":path"], pseudo[":method"], pseudo[":authority"]
		if len(pseudo) != 4 || !strings.HasPrefix(m.path, "/") || !validToken(m.method) || pseudo[":scheme"] != "https" || strings.ContainsAny(pseudo[":authority"], " /?#@\t") || pseudo[":authority"] == "" {
			return messageError
		}
	} else {
		status := pseudo[":status"]
		code, err := strconv.Atoi(status)
		if len(pseudo) != 1 || len(status) != 3 || err != nil || code < 100 || code > 599 || code == 101 {
			return messageError
		}
		if code < 200 {
			return nil
		}
		m.status = code
	}
	m.headers, m.hasLength, m.length = true, hasLength, length
	return nil
}

func validToken(s string) bool {
	for i := range len(s) {
		b := s[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
			strings.IndexByte("!#$%&'*+-.^`_|~", b) >= 0 {
			continue
		}
		return false
	}
	return s != ""
}

func validFieldValue(s string) bool {
	for i := range len(s) {
		if b := s[i]; b < ' ' && b != '\t' || b == 127 {
			return false
		}
	}
	return true
}

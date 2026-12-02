package quic

import (
	"crypto/tls"
	"errors"
)

// State describes the lifetime of the connection's wire state.
type State uint8

const (
	Active State = iota
	Closing
	Draining
	Closed
)

const maxCloseReason = 256

// ErrStatelessReset is reported by Conn.Err when the peer resets the connection.
var ErrStatelessReset = errors.New("quic: stateless reset")

type transportError uint64

const (
	errInternal           transportError = 0x1
	errFlowControl        transportError = 0x3
	errStreamLimit        transportError = 0x4
	errStreamState        transportError = 0x5
	errFinalSize          transportError = 0x6
	errFrameEncoding      transportError = 0x7
	errTransportParameter transportError = 0x8
	errConnectionIDLimit  transportError = 0x9
	errProtocolViolation  transportError = 0xa
	errCryptoBuffer       transportError = 0xd
	errKeyUpdate          transportError = 0xe
	errAEADLimit          transportError = 0xf
	errVersionNegotiation transportError = 0x11
	cryptoErrorBase                      = 0x100
)

func (e transportError) Error() string {
	switch e {
	case errInternal:
		return "quic: internal error"
	case errFlowControl:
		return "quic: flow control error"
	case errStreamLimit:
		return "quic: stream limit error"
	case errStreamState:
		return "quic: stream state error"
	case errFinalSize:
		return "quic: final size error"
	case errFrameEncoding:
		return "quic: frame encoding error"
	case errTransportParameter:
		return "quic: transport parameter error"
	case errConnectionIDLimit:
		return "quic: connection ID limit error"
	case errCryptoBuffer:
		return "quic: crypto buffer exceeded"
	case errKeyUpdate:
		return "quic: key update error"
	case errAEADLimit:
		return "quic: AEAD limit reached"
	case errVersionNegotiation:
		return "quic: version negotiation failed"
	}
	return ErrProtocol.Error()
}

func (e transportError) Unwrap() error { return ErrProtocol }

func transportCode(err error) uint64 {
	var transport transportError
	var alert tls.AlertError
	switch {
	case errors.As(err, &transport):
		return uint64(transport)
	case errors.As(err, &alert):
		return cryptoErrorBase + uint64(alert)
	case errors.Is(err, ErrProtocol):
		return uint64(errProtocolViolation)
	default:
		return uint64(errInternal)
	}
}

type closeState struct {
	state        State
	until, again Time
	pending      uint8
	code         uint64
	frame        uint64
	app          bool
	local        bool
	reason       string
}

// PeerClose is the error reported when a peer terminates the connection.
type PeerClose struct {
	Code        uint64
	Frame       uint64
	Application bool
	Reason      string
}

func (e *PeerClose) Error() string {
	if e.Reason != "" {
		return "quic: peer closed: " + e.Reason
	}
	return "quic: peer closed"
}

func (c *Conn) State() State { return c.close.state }

// LocalClose describes a CONNECTION_CLOSE initiated by this connection.
type LocalClose struct {
	Code, Frame uint64
	Application bool
	Reason      string
}

// LocalClose returns the local wire close details, if one was initiated.
func (c *Conn) LocalClose() (LocalClose, bool) {
	q := &c.close
	return LocalClose{Code: q.code, Frame: q.frame, Application: q.app, Reason: q.reason}, q.local
}

// CloseWithError initiates a wire close. The caller continues driving Send,
// Receive and timers until State returns Closed.
func (c *Conn) CloseWithError(now Time, code uint64, reason string) {
	c.setTime(now)
	c.startClose(min(code, maxOffset), 0, true, reason[:min(len(reason), maxCloseReason)])
}

func (c *Conn) startClose(code, frame uint64, app bool, reason string) {
	if c.close.state != Active {
		return
	}
	c.deferred = nil
	c.close = closeState{
		state: Closing, until: c.now + 3*c.ptoPeriod(2),
		code: code, frame: frame, app: app, reason: reason, local: true,
	}
	c.queueClose()
}

func (c *Conn) queueClose() {
	q := &c.close
	if c.now < q.again {
		return
	}
	for i := range c.spaces {
		s := &c.spaces[i]
		if !s.discarded && s.tx.aead != nil && s.tx.sealed < s.tx.sealLimit && (!c.confirmed || i == 2) {
			q.pending |= 1 << i
		}
	}
	q.again = c.now + c.ptoPeriod(2)
}

func (c *Conn) receiveClose(i int, typ uint64, r *reader) {
	code := r.v()
	var frame uint64
	if typ == 0x1c {
		frame = r.v()
	}
	reason := r.take(r.v())
	if r.bad || (typ == 0x1d && i != 2) {
		r.bad = true
		return
	}
	c.enterDraining(&PeerClose{Code: code, Frame: frame, Application: typ == 0x1d, Reason: string(reason)})
}

func (c *Conn) enterDraining(err error) {
	if c.close.state == Active {
		c.close.until = c.now + 3*c.ptoPeriod(2)
	}
	c.close.state = Draining
	c.close.pending = 0
	c.deferred = nil
	c.probes = [3]uint8{}
	c.err = err
}

func (c *Conn) appendClose(i int, b []byte) []byte {
	q := &c.close
	if q.app && i == 2 {
		b = varint(append(b, 0x1d), q.code)
	} else {
		code := q.code
		if q.app {
			code = 0xc // APPLICATION_ERROR is safe to disclose before 1-RTT.
		}
		b = varint(append(b, 0x1c), code)
		b = varint(b, q.frame)
	}
	reason := q.reason
	if q.app && i != 2 {
		reason = ""
	}
	b = varint(b, uint64(len(reason)))
	return append(b, reason...)
}

// A closing connection may receive a close after other frames. Skip their
// wire encodings without running the active connection's frame handlers.
func (c *Conn) findPeerClose(i int, data []byte) {
	r := reader{b: data}
	for len(r.b) != 0 && !r.bad {
		t := r.v()
		switch {
		case t == 0x1c || t == 0x1d:
			c.receiveClose(i, t, &r)
			return
		case t == 0 || t == 1 || t == 0x1e:
		case t == 2 || t == 3:
			r.v()
			r.v()
			count := r.v()
			r.v()
			if count > uint64(len(r.b)/2) {
				return
			}
			for range count {
				r.v()
				r.v()
			}
			if t == 3 {
				r.v()
				r.v()
				r.v()
			}
		case t == 4:
			r.v()
			r.v()
			r.v()
		case t == 5 || t == 0x11 || t == 0x15:
			r.v()
			r.v()
		case t == 6:
			r.v()
			r.take(r.v())
		case t == 7:
			r.take(r.v())
		case t >= 8 && t <= 15:
			r.v()
			if t&4 != 0 {
				r.v()
			}
			if t&2 == 0 {
				return // this STREAM consumes the remainder
			}
			r.take(r.v())
		case t == 0x10 || t >= 0x12 && t <= 0x17 || t == 0x19:
			r.v()
		case t == 0x18:
			r.v()
			r.v()
			n := r.take(1)
			if n == nil || n[0] == 0 || n[0] > 20 {
				return
			}
			r.take(uint64(n[0]) + 16)
		case t == 0x1a || t == 0x1b:
			r.take(8)
		default:
			return
		}
	}
}

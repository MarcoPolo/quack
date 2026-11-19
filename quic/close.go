package quic

// State describes the lifetime of the connection's wire state.
type State uint8

const (
	Active State = iota
	Closing
	Draining
	Closed
)

const maxCloseReason = 256

type transportError uint64

const (
	errFlowControl        transportError = 0x3
	errStreamLimit        transportError = 0x4
	errStreamState        transportError = 0x5
	errFinalSize          transportError = 0x6
	errFrameEncoding      transportError = 0x7
	errTransportParameter transportError = 0x8
	errConnectionIDLimit  transportError = 0x9
)

func (e transportError) Error() string {
	switch e {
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
	}
	return ErrProtocol.Error()
}

func (e transportError) Unwrap() error { return ErrProtocol }

type closeState struct {
	state        State
	until, again Time
	pending      uint8
	code         uint64
	app          bool
	reason       string
}

// PeerClose is the error reported when a peer terminates the connection.
type PeerClose struct {
	Code        uint64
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

// CloseWithError initiates a wire close. The caller continues driving Send,
// Receive and timers until State returns Closed.
func (c *Conn) CloseWithError(now Time, code uint64, reason string) {
	c.setTime(now)
	c.startClose(min(code, 1<<62-1), true, reason[:min(len(reason), maxCloseReason)])
}

func (c *Conn) startClose(code uint64, app bool, reason string) {
	if c.close.state != Active {
		return
	}
	c.deferred = nil
	c.close = closeState{
		state: Closing, until: c.now + 3*c.ptoPeriod(2),
		code: code, app: app, reason: reason,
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
		if !s.discarded && s.tx.aead != nil && (!c.confirmed || i == 2) {
			q.pending |= 1 << i
		}
	}
	q.again = c.now + c.ptoPeriod(2)
}

func (c *Conn) receiveClose(i int, typ uint64, r *reader) {
	code := r.v()
	if typ == 0x1c {
		r.v() // triggering frame type
	}
	reason := r.take(r.v())
	if r.bad || (typ == 0x1d && i != 2) {
		r.bad = true
		return
	}
	if c.close.state == Active {
		c.close.until = c.now + 3*c.ptoPeriod(2)
	}
	c.close.state = Draining
	c.close.pending = 0
	c.deferred = nil
	c.err = &PeerClose{Code: code, Application: typ == 0x1d, Reason: string(reason)}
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
		b = append(b, 0) // triggering frame type unknown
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

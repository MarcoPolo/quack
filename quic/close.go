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

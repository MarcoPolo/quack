package quic

import (
	"encoding/binary"
	"io"
	"iter"
	"net/netip"
)

const endpointCIDLen = 12
const endpointBatch = 32
const maxVersionNegotiationSize = 7 + 2*255 + 2*4 // Long header with two maximum-length CIDs and two versions.

type AddressedDatagram struct {
	Datagram
	Addr netip.AddrPort
}

type initialRoute struct {
	id     [20]byte
	length uint8
	addr   netip.AddrPort
}

type endpointConn struct {
	conn  *Conn
	route initialRoute
}

// Endpoint owns the routing state for one server listener. Its caller
// serializes all calls to Endpoint and to its connections.
type Endpoint struct {
	config    Config
	slots     []endpointConn
	free      []int
	initials  map[initialRoute]int
	cursor    int
	retryKey  [32]byte
	stateless [endpointBatch]struct {
		data   [maxVersionNegotiationSize]byte
		length int
		addr   netip.AddrPort
	}
	statelessCount int
}

// NewEndpoint makes a bounded listener. maxConnections includes closing
// and draining connections whose CIDs are still registered.
func NewEndpoint(cfg Config, maxConnections int) (*Endpoint, error) {
	if cfg.TLS == nil || cfg.Random == nil || !cfg.validStreamLimits() || cfg.MaxDatagramFrameSize > maxOffset || maxConnections < 1 || maxConnections > 65535 ||
		cfg.PathUDPPayloadLimit != 0 && cfg.PathUDPPayloadLimit < minInitialSize ||
		(cfg.MaxUDPPayloadSize != 0 && (cfg.MaxUDPPayloadSize < minInitialSize || cfg.MaxUDPPayloadSize > MaxDatagramSize)) {
		return nil, ErrProtocol
	}
	if cfg.EnableSessions && cfg.AllowEarlyData && cfg.EarlyDataReplayCache == nil {
		cfg.EarlyDataReplayCache = new(EarlyDataReplayCache)
	}
	e := &Endpoint{
		config:   cfg,
		slots:    make([]endpointConn, maxConnections),
		free:     make([]int, maxConnections),
		initials: make(map[initialRoute]int, maxConnections),
	}
	if cfg.RequireRetry {
		if _, err := io.ReadFull(cfg.Random, e.retryKey[:]); err != nil {
			return nil, err
		}
	}
	if e.config.StatelessResetKey == ([32]byte{}) {
		if _, err := io.ReadFull(cfg.Random, e.config.StatelessResetKey[:]); err != nil {
			return nil, err
		}
	}
	for i := range e.free {
		e.free[i] = maxConnections - 1 - i
	}
	return e, nil
}

// PeerAddress returns the address of a connection currently owned by e.
func (e *Endpoint) PeerAddress(c *Conn) netip.AddrPort {
	if c.localLen == endpointCIDLen {
		i := int(binary.BigEndian.Uint16(c.local[:2])) - 1
		if i >= 0 && i < len(e.slots) && e.slots[i].conn == c {
			return c.path.peer
		}
	}
	return netip.AddrPort{}
}

func (e *Endpoint) Connections() iter.Seq[*Conn] {
	return func(yield func(*Conn) bool) {
		for _, slot := range e.slots {
			if slot.conn != nil && !yield(slot.conn) {
				return
			}
		}
	}
}

func (e *Endpoint) route(id []byte, addr netip.AddrPort, short bool) *Conn {
	if len(id) != endpointCIDLen {
		return nil
	}
	i := int(binary.BigEndian.Uint16(id)) - 1
	if i < 0 || i >= len(e.slots) {
		return nil
	}
	slot := &e.slots[i]
	if slot.conn != nil && (short || slot.conn.path.peer == addr || slot.conn.confirmed) && equalCID(id, slot.conn.LocalID()) {
		return slot.conn
	}
	return nil
}

func (e *Endpoint) destination(d AddressedDatagram) (*Conn, initialRoute, bool) {
	b := d.Data
	if len(b) == 0 {
		return nil, initialRoute{}, false
	}
	if b[0]&0x80 == 0 {
		if len(b) >= 1+endpointCIDLen {
			if c := e.route(b[1:1+endpointCIDLen], d.Addr, true); c != nil && c.State() != Closed {
				return c, initialRoute{}, false
			}
		}
		return nil, initialRoute{}, false
	}
	_, dst, _, ok := longHeader(b)
	if !ok || !supportsVersion(binary.BigEndian.Uint32(b[1:5]), e.config.EnableVersion2) {
		return nil, initialRoute{}, false
	}
	if c := e.route(dst, d.Addr, false); c != nil {
		return c, initialRoute{}, false
	}
	// Initials and 0-RTT packets can still target the client's first DCID.
	kind := packetKind(b[0], binary.BigEndian.Uint32(b[1:5]))
	if (kind != 0 && kind != 1) || len(dst) < 8 {
		return nil, initialRoute{}, false
	}
	key := initialRoute{length: uint8(len(dst)), addr: d.Addr}
	copy(key.id[:], dst)
	if i, ok := e.initials[key]; ok {
		return e.slots[i].conn, key, false
	}
	if kind != 0 || b[0]&0x40 == 0 || len(b) < minInitialSize {
		return nil, initialRoute{}, false
	}
	return nil, key, true
}

// Receive routes whole datagrams and batches adjacent packets for a
// connection. Invalid packets and per-connection errors are isolated.
func (e *Endpoint) Receive(now Time, in []AddressedDatagram) {
	var batch [endpointBatch]Datagram
	var current *Conn
	var source netip.AddrPort
	n := 0
	flush := func() {
		if n != 0 {
			current.receiveFrom(now, batch[:n], source)
			n = 0
		}
	}
	for _, d := range in {
		c, key, initial := e.destination(d)
		if c != current || source != d.Addr || n == len(batch) {
			flush()
		}
		current, source = c, d.Addr
		switch {
		case c != nil:
			batch[n] = d.Datagram
			n++
		case e.detectStatelessReset(now, d):
		case initial:
			e.accept(now, d, key)
		case len(d.Data) != 0 && d.Data[0]&0x80 != 0:
			e.negotiate(d)
		default:
			e.queueStatelessReset(d)
		}
	}
	flush()
}

func (e *Endpoint) detectStatelessReset(now Time, d AddressedDatagram) bool {
	if len(d.Data) < minStatelessResetSize {
		return false
	}
	matched := false
	for _, slot := range e.slots {
		if c := slot.conn; c != nil && c.matchesStatelessReset(d.Data, d.Addr) {
			if c.State() < Draining {
				c.setTime(now)
				c.enterDraining(ErrStatelessReset)
			}
			matched = true
		}
	}
	return matched
}

func (e *Endpoint) accept(now Time, d AddressedDatagram, key initialRoute) {
	if len(e.free) == 0 || !d.Addr.IsValid() {
		return
	}
	i := e.free[len(e.free)-1]
	var original []byte
	if e.config.RequireRetry {
		off, dst, src, _ := longHeader(d.Data)
		r := reader{b: d.Data[off:]}
		token := r.take(r.v())
		if r.bad {
			return
		}
		if len(token) == 0 {
			e.queueRetry(now, d, dst, src)
			return
		}
		original = e.validateRetry(now, d.Addr, dst, src, token, binary.BigEndian.Uint32(d.Data[1:5]))
		if original == nil {
			return
		}
	}
	c, err := newServer(e.config, d.Data, i+1, original)
	if err != nil {
		return
	}
	c.path.peer, c.path.random = d.Addr, e.config.Random
	err = c.receiveFrom(now, []Datagram{d.Datagram}, d.Addr)
	// An authenticated first Initial can fail the handshake and queue a close.
	if c.State() != Closing && (err != nil || c.spaces[0].recv.n == 0) {
		c.Close()
		return
	}
	e.free = e.free[:len(e.free)-1]
	e.slots[i] = endpointConn{c, key}
	e.initials[key] = i
}

func (e *Endpoint) negotiate(d AddressedDatagram) {
	b := d.Data
	if len(b) < minInitialSize || b[0]&0x80 == 0 || e.statelessCount == len(e.stateless) {
		return
	}
	if version := binary.BigEndian.Uint32(b[1:5]); version == 0 || supportsVersion(version, e.config.EnableVersion2) {
		return
	}
	_, dst, src, ok := longHeaderIDs(b)
	if !ok || !d.Addr.IsValid() {
		return
	}
	v := &e.stateless[e.statelessCount]
	if _, err := io.ReadFull(e.config.Random, v.data[:1]); err != nil {
		return
	}
	v.data[0] |= 0x80
	out := append(v.data[:1], 0, 0, 0, 0, byte(len(src)))
	out = append(out, src...)
	out = append(out, byte(len(dst)))
	out = append(out, dst...)
	out = binary.BigEndian.AppendUint32(out, Version1)
	if e.config.EnableVersion2 {
		out = binary.BigEndian.AppendUint32(out, Version2)
	}
	v.length, v.addr = len(out), d.Addr
	e.statelessCount++
}

// Send fills caller-owned buffers and associates each packet with its peer.
// Supply the configured maximum payload capacity for every entry.
func (e *Endpoint) Send(now Time, out []AddressedDatagram) int {
	return e.send(now, out, nil)
}

// SendWithOwners associates each output with the connection that sent it.
// Owners must have room for every output buffer. Stateless sends have a nil owner.
func (e *Endpoint) SendWithOwners(now Time, out []AddressedDatagram, owners []*Conn) int {
	return e.send(now, out, owners[:len(out)])
}

func (e *Endpoint) send(now Time, out []AddressedDatagram, owners []*Conn) int {
	n := 0
	for n < min(e.statelessCount, len(out)) {
		v := &e.stateless[n]
		if cap(out[n].Data) < v.length {
			break
		}
		out[n].Datagram = Datagram{Data: append(out[n].Data[:0], v.data[:v.length]...)}
		out[n].Addr = v.addr
		n++
	}
	if owners != nil {
		clear(owners[:n])
	}
	if n != 0 {
		copy(e.stateless[:], e.stateless[n:e.statelessCount])
		e.statelessCount -= n
	}
	var batch [endpointBatch]Datagram
	for visited := 0; visited < len(e.slots) && n < len(out); visited++ {
		slot := &e.slots[e.cursor]
		e.cursor = (e.cursor + 1) % len(e.slots)
		if slot.conn == nil {
			continue
		}
		b := batch[:min(len(batch), len(out)-n)]
		for i := range b {
			b[i] = out[n+i].Datagram
		}
		k := slot.conn.Send(now, b)
		if owners != nil {
			for i := range k {
				owners[n+i] = slot.conn
			}
		}
		for i := range k {
			addr := b[i].pathAddr
			if !addr.IsValid() {
				addr = slot.conn.path.peer
			}
			out[n+i] = AddressedDatagram{b[i], addr}
		}
		n += k
	}
	return n
}

func (e *Endpoint) NextTimeout() Time {
	t := Never
	for c := range e.Connections() {
		t = min(t, c.NextTimeout())
	}
	return t
}

func (e *Endpoint) HandleTimeout(now Time) {
	for i, slot := range e.slots {
		if slot.conn == nil {
			continue
		}
		slot.conn.HandleTimeout(now)
		if slot.conn.State() == Closed {
			delete(e.initials, slot.route)
			e.slots[i] = endpointConn{}
			e.free = append(e.free, i)
		}
	}
}

// Close disposes of all connections immediately.
func (e *Endpoint) Close() {
	for i, slot := range e.slots {
		if slot.conn != nil {
			slot.conn.Close()
			e.slots[i] = endpointConn{}
			e.free = append(e.free, i)
		}
	}
	clear(e.initials)
	e.statelessCount = 0
}

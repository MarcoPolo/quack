package quic

import "net/netip"

const maxDeferredPackets = 4

type deferredPacket struct {
	source                     netip.AddrPort
	slot, length, datagramSize int
	space                      int
	ecn                        ECN
	receivedAt                 Time
}

type deferredPackets struct {
	packets [maxDeferredPackets]deferredPacket
	data    [maxDeferredPackets][MaxDatagramSize]byte
	count   int
}

func (c *Conn) deferPacket(space int, data []byte, ecn ECN) {
	if c.close.state != Active || c.spaces[space].discarded || len(data) > len(c.scratch) {
		return
	}
	q := c.deferred
	if q == nil {
		q = new(deferredPackets)
		for i := range q.packets {
			q.packets[i].slot = i
		}
		c.deferred = q
	}
	if q.count == len(q.packets) {
		return
	}
	slot := q.packets[q.count].slot
	copy(q.data[slot][:], data)
	q.packets[q.count] = deferredPacket{
		source: c.path.source, slot: slot, length: len(data),
		datagramSize: c.path.received, space: space, ecn: ecn, receivedAt: c.now,
	}
	q.count++
}

func (q *deferredPackets) remove(i int) {
	slot := q.packets[i].slot
	q.count--
	copy(q.packets[i:], q.packets[i+1:q.count+1])
	q.packets[q.count] = deferredPacket{slot: slot}
}

func (c *Conn) replayDeferred() (uint64, error) {
	q := c.deferred
	source, size := c.path.source, c.path.received
	defer func() { c.path.source, c.path.received = source, size }()

	for i := 0; c.deferred != nil && i < q.count; {
		p := q.packets[i]
		// A Handshake packet can make an earlier 1-RTT packet decryptable,
		// so restart the scan after each replay.
		if c.spaces[p.space].rx.aead == nil {
			i++
			continue
		}
		q.remove(i)
		// Receive already credited the datagram at arrival. Restore its
		// metadata for ECN and any path validation triggered by this packet.
		c.path.source, c.path.received = p.source, p.datagramSize
		if _, _, frame, err := c.receivePacket(q.data[p.slot][:p.length], p.ecn, p.receivedAt); err != nil {
			return frame, err
		}
		i = 0
	}
	// Keep the allocation available between the Handshake and 1-RTT keys.
	if q.count == 0 && c.ready {
		c.deferred = nil
	}
	return 0, nil
}

package quic

import "io"

const maxClientCIDs = 4
const maxNewClientCIDFrameSize = 1 + 8 + 8 + 1 + 8 + 16

// Servers route through the endpoint's fixed CID and do not issue spare IDs.
type clientCIDs struct {
	// A replacement flight can leave up to limit-1 older IDs routable
	// until the peer acknowledges their retirement.
	entries     [2*maxClientCIDs - 1]clientCID
	next        uint64
	latestUsed  uint64
	retirePrior uint64
	pending     uint8
}

type clientCID struct {
	id          [8]byte
	token       [16]byte
	sequence    uint64
	retirePrior uint64
	valid       bool
}

func (c *Conn) supplyClientCIDs(received uint64) error {
	ids := &c.clientCIDs
	limit := int(min(c.peerActiveConnectionIDLimit(), maxClientCIDs))
	ids.latestUsed = max(ids.latestUsed, received)

	active := 0
	waitingForRetire := false
	for _, entry := range ids.entries {
		if entry.valid {
			if entry.sequence < ids.retirePrior {
				waitingForRetire = true
			} else {
				active++
			}
		}
	}
	if active == limit && ids.latestUsed == ids.next-1 &&
		ids.latestUsed > ids.retirePrior && !waitingForRetire {
		// The peer has used the last spare. Request retirement of older
		// IDs to make room for new ones (RFC 9000 §§5.1.1–5.1.2, 9.5).
		ids.retirePrior = ids.latestUsed
		active = 1
	}
	for i := range ids.entries {
		entry := &ids.entries[i]
		if active >= limit {
			break
		}
		if entry.valid {
			continue
		}
		if _, err := io.ReadFull(c.path.random, entry.id[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(c.path.random, entry.token[:]); err != nil {
			return err
		}
		entry.sequence, entry.retirePrior, entry.valid = ids.next, ids.retirePrior, true
		ids.pending |= 1 << i
		ids.next++
		active++
	}
	return nil
}

func (c *Conn) retireClientCID(sequence, received uint64) error {
	ids := &c.clientCIDs
	if sequence >= ids.next || sequence == received {
		return ErrProtocol
	}
	for i := range ids.entries {
		entry := &ids.entries[i]
		if entry.valid && entry.sequence == sequence {
			if ids.pending&(1<<i) != 0 {
				return ErrProtocol // This CID has not been sent yet.
			}
			*entry = clientCID{}
			return c.supplyClientCIDs(received)
		}
	}
	return nil
}

func (c *Conn) clientCID(sequence uint64) *clientCID {
	for i := range c.clientCIDs.entries {
		entry := &c.clientCIDs.entries[i]
		if entry.valid && entry.sequence == sequence {
			return entry
		}
	}
	return nil
}

func (c *Conn) matchClientCID(id [8]byte) (uint64, bool) {
	ids := &c.clientCIDs
	for i := range ids.entries {
		entry := &ids.entries[i]
		if entry.valid && entry.id == id && ids.pending&(1<<i) == 0 {
			return entry.sequence, true
		}
	}
	return 0, false
}

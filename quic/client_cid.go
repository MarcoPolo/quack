package quic

import "io"

// Keep one spare client CID available for a server validating a new NAT binding.
// Servers route through the endpoint's fixed CID and do not issue spare IDs.
type clientCIDs struct {
	entries [2]clientCID
	next    uint64
	pending uint8
}

type clientCID struct {
	id       [8]byte
	token    [16]byte
	sequence uint64
}

func (c *Conn) issueClientCID(index int) error {
	entry := &c.clientCIDs.entries[index]
	if _, err := io.ReadFull(c.path.random, entry.id[:]); err != nil {
		return err
	}
	if _, err := io.ReadFull(c.path.random, entry.token[:]); err != nil {
		return err
	}
	entry.sequence = c.clientCIDs.next
	c.clientCIDs.pending |= 1 << index
	c.clientCIDs.next++
	return nil
}

func (c *Conn) retireClientCID(sequence, received uint64) error {
	if sequence >= c.clientCIDs.next || sequence == received {
		return ErrProtocol
	}
	for i := range c.clientCIDs.entries {
		entry := &c.clientCIDs.entries[i]
		if entry.sequence == sequence {
			return c.issueClientCID(i)
		}
	}
	return nil
}

func (c *Conn) clientCID(sequence uint64) *clientCID {
	for i := range c.clientCIDs.entries {
		entry := &c.clientCIDs.entries[i]
		if entry.sequence == sequence {
			return entry
		}
	}
	return nil
}

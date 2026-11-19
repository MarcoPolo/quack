package quic

// UpdateKeys initiates a 1-RTT key update after handshake confirmation.
// Each subsequent update requires an acknowledgment in the current phase.
func (c *Conn) UpdateKeys() (bool, error) {
	s := &c.spaces[2]
	if c.close.state != Active || !c.confirmed || s.largestAck <= s.txPhaseStart || s.txPhase != s.rxPhase ||
		s.tx.aead == nil || s.txNext.aead == nil || s.txNext.sealed >= s.txNext.updateAt {
		return false, nil
	}
	if err := s.advanceWriteKeys(); err != nil {
		return false, err
	}
	c.keyUpdatePing = true
	return true, nil
}

func (s *space) advanceWriteKeys() error {
	s.tx = s.txNext
	s.txPhase = !s.txPhase
	s.txPhaseStart = s.next
	return s.tx.next(&s.txNext)
}

// KeyUpdateConfirmed reports whether both peers switched to the current phase
// and the peer acknowledged a packet protected with the updated keys.
func (c *Conn) KeyUpdateConfirmed() bool {
	s := &c.spaces[2]
	return s.txPhaseStart != 0 && s.txPhase == s.rxPhase && s.largestAck > s.txPhaseStart
}

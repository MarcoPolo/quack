package quic

import (
	"errors"
	"net/netip"
	"testing"
)

func migrateTestPath(p *corePair) netip.AddrPort {
	p.t.Helper()
	old := p.peer
	if !p.server.PathValidated() {
		p.t.Fatal("original path was not validated")
	}
	p.peer = netip.AddrPortFrom(old.Addr(), old.Port()+1)
	p.now += 100000
	p.client.keyUpdatePing = true
	p.sendClient()
	if !p.server.path.probing || p.endpoint.PeerAddress(p.server) != p.peer {
		p.t.Fatal("peer did not start validating the new path")
	}
	return old
}

func previousPathChallenge(p *corePair, old netip.AddrPort) []byte {
	p.t.Helper()
	p.prepare()
	var token []byte
	for _, d := range p.addressed[:p.endpoint.Send(p.now, p.addressed[:])] {
		if d.Addr != old {
			continue
		}
		if len(d.Data) != minInitialSize {
			p.t.Fatalf("old path probe size = %d, want %d", len(d.Data), minInitialSize)
		}
		data := openShortTestPacket(p.t, &p.server.spaces[2].tx, p.client.localLen, d.Datagram)
		if data[0] != pathChallengeType || token != nil {
			p.t.Fatalf("unexpected packet to the previous path, first frame = %#x", data[0])
		}
		for _, b := range data[pathFrameLen:] {
			if b != 0 {
				p.t.Fatalf("old path probe carried a frame after PATH_CHALLENGE: %#x", b)
			}
		}
		token = data[1:pathFrameLen]
	}
	return token
}

func answerPreviousPathChallenge(p *corePair, addr netip.AddrPort, token []byte, extraFrames ...byte) {
	p.t.Helper()
	p.prepare()
	d := &p.packets[0]
	frames := append([]byte{pathResponseType}, token...)
	frames = append(frames, extraFrames...)
	n := p.client.sendPacket(2, d.Data[:0:minInitialSize], false, frames, true, 0)
	if n == 0 {
		p.t.Fatal("could not send previous path response")
	}
	d.Data = d.Data[:n]
	p.endpoint.Receive(p.now, []AddressedDatagram{{Datagram: *d, Addr: addr}})
}

func TestPathValidationDropsUnresponsivePreviousPath(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	old := migrateTestPath(p)
	if previousPathChallenge(p, old) == nil {
		t.Error("no PATH_CHALLENGE sent to the previous path")
	}
	if p.server.path.sentChallenges == 0 {
		t.Fatal("no PATH_CHALLENGE sent to the new path")
	}
	checkSilentPathFailure(p)
	if got := p.endpoint.PeerAddress(p.server); p.server.PathValidated() || got == old {
		t.Fatalf("used the unanswered previous path as fallback: peer=%v, validated=%t", got, p.server.PathValidated())
	}
}

func TestPathValidationReturnsToRevalidatedPathOnNonProbingPacket(t *testing.T) {
	p := newCorePair(t, true, DatagramSize, DatagramSize)
	old := migrateTestPath(p)
	token := previousPathChallenge(p, old)
	if token == nil {
		t.Fatal("no PATH_CHALLENGE sent to the previous path")
	}
	answerPreviousPathChallenge(p, old, token, 1) // PING makes the response non-probing.
	if got := p.endpoint.PeerAddress(p.server); got != old || !p.server.PathValidated() {
		t.Fatalf("previous path did not resume after a non-probing response: peer=%v, validated=%t", got, p.server.PathValidated())
	}
}

func TestFirstPathValidationFailureClosesSilently(t *testing.T) {
	client, server := featureConfigs(t)
	p := newFeaturePair(t, client, server)
	p.sendClient()
	for p.server = range p.endpoint.Connections() {
	}
	if p.server == nil || p.server.Ready() || p.server.PathValidated() {
		t.Fatal("expected an incomplete handshake on an unvalidated first path")
	}
	// The first address normally gets validated by a Handshake packet. Arm
	// the path timer before that happens to exercise expiry with no fallback.
	p.server.startPathValidation()
	checkSilentPathFailure(p)
}

func checkSilentPathFailure(p *corePair) {
	p.t.Helper()
	p.now = p.server.path.expires
	p.endpoint.HandleTimeout(p.now)
	if state, err := p.server.State(), p.server.Err(); state != Closed || !errors.Is(err, ErrPathValidation) {
		p.t.Errorf("path failure left state %v and error %v, want Closed and ErrPathValidation", state, err)
	}
	if p.server.Pending() || p.server.NextTimeout() != Never {
		p.t.Error("expired path left pending work or a deadline")
	}
	p.prepare()
	if n := p.endpoint.Send(p.now, p.addressed[:]); n != 0 {
		p.t.Errorf("endpoint sent %d datagrams at validation expiry, want 0", n)
	}
	for range p.endpoint.Connections() {
		p.t.Error("endpoint retained the connection after validation expiry")
	}
	p.prepare()
	if n := p.server.Send(p.now+1e9, p.packets[:]); n != 0 {
		p.t.Errorf("connection sent %d datagrams after validation expiry, want 0", n)
	}
}

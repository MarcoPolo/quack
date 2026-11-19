package quic

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"math"
	"sync"
)

const earlyDataCacheSize = 4096

// EarlyDataReplayCache makes 0-RTT tickets single-use. The zero value is ready
// to use. A cache can be shared by multiple servers in the same process and
// must not be copied after first use. It tracks the most recent 4096 issued
// tickets. Evicted tickets can still resume at 1-RTT.
type EarlyDataReplayCache struct {
	mu     sync.Mutex
	issuer [16]byte
	issued uint64
	unused [earlyDataCacheSize]bool
}

var standaloneEarlyDataReplayCache EarlyDataReplayCache

const earlyDataTicketPrefix = "quic 0-rtt ticket id\x00"

// crypto/tls exposes the ticket's authenticated Extra at QUICResumeSession.
// The cache's random issuer scopes tickets to this cache lifetime. The serial
// distinguishes tickets from the same issuer and indexes the ring directly.
type earlyDataTicketID struct {
	issuer [16]byte
	serial uint64
}

func (r *EarlyDataReplayCache) issue() []byte {
	r.mu.Lock()
	if r.issued == 0 || r.issued == math.MaxUint64 {
		rand.Read(r.issuer[:])
		r.issued = 0
	}
	r.issued++
	r.unused[r.issued%earlyDataCacheSize] = true
	id := earlyDataTicketID{r.issuer, r.issued}
	r.mu.Unlock()
	var extra [len(earlyDataTicketPrefix) + 16 + 8]byte
	n := copy(extra[:], earlyDataTicketPrefix)
	n += copy(extra[n:], id.issuer[:])
	binary.BigEndian.PutUint64(extra[n:], id.serial)
	return extra[:]
}

// reserve temporarily consumes a ticket before TLS decides whether to accept
// 0-RTT. Unknown, used, and evicted tickets all fall back to 1-RTT.
func (r *EarlyDataReplayCache) reserve(s *tls.SessionState) earlyDataTicketID {
	for _, extra := range s.Extra {
		id, ok := bytes.CutPrefix(extra, []byte(earlyDataTicketPrefix))
		if !ok || len(id) != 24 {
			continue
		}
		ticket := earlyDataTicketID{[16]byte(id), binary.BigEndian.Uint64(id[16:])}
		r.mu.Lock()
		defer r.mu.Unlock()
		slot := &r.unused[ticket.serial%earlyDataCacheSize]
		if !r.contains(ticket) || !*slot {
			return earlyDataTicketID{}
		}
		*slot = false
		return ticket
	}
	return earlyDataTicketID{}
}

func (r *EarlyDataReplayCache) release(id earlyDataTicketID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.contains(id) {
		r.unused[id.serial%earlyDataCacheSize] = true
	}
}

// contains reports whether the ring still tracks this ticket's serial.
// The caller holds r.mu.
func (r *EarlyDataReplayCache) contains(id earlyDataTicketID) bool {
	return id.issuer == r.issuer && id.serial != 0 && id.serial <= r.issued && r.issued-id.serial < earlyDataCacheSize
}

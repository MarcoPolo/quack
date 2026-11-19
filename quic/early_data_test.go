package quic

import (
	"crypto/tls"
	"testing"
)

func TestEarlyDataReplayCacheEviction(t *testing.T) {
	var cache, other EarlyDataReplayCache
	issue := func(r *EarlyDataReplayCache) *tls.SessionState {
		return &tls.SessionState{Extra: [][]byte{r.issue()}}
	}
	used, oldest := issue(&cache), issue(&cache)
	if cache.reserve(issue(&other)).serial != 0 {
		t.Fatal("accepted a ticket issued by a different cache")
	}
	if cache.reserve(used).serial == 0 || cache.reserve(used).serial != 0 {
		t.Fatal("expected the ticket to be usable once")
	}
	for range earlyDataCacheSize - 1 {
		cache.issue()
	}
	if cache.reserve(used).serial != 0 {
		t.Fatal("eviction made a used ticket eligible again")
	}
	id := cache.reserve(oldest)
	if id.serial == 0 {
		t.Fatal("evicted the oldest remaining ticket too early")
	}
	fresh := issue(&cache)
	cache.release(id)
	if cache.reserve(oldest).serial != 0 || cache.reserve(fresh).serial == 0 {
		t.Fatal("evicted ticket or its reservation affected the newly issued ticket")
	}
}

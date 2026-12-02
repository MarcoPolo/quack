package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func TestQUICCloseLine(t *testing.T) {
	for _, tc := range []struct {
		event udp.ServerEvent
		cause string
	}{
		{udp.ServerEvent{Err: quic.ErrIdle}, "idle"},
		{udp.ServerEvent{Err: quic.ErrStatelessReset}, "stateless-reset"},
		{udp.ServerEvent{LocallyClosed: true, LocalClose: quic.LocalClose{Code: 8, Frame: 6, Reason: "bad parameter"}}, `local code=0x8 frame=0x6 app=false reason="bad parameter"`},
		{udp.ServerEvent{PeerClose: &quic.PeerClose{Code: 10, Frame: 28, Reason: "bad\nframe"}}, `peer code=0xa frame=0x1c app=false reason="bad\nframe"`},
		{udp.ServerEvent{Err: errors.New("path failed")}, `transport err="path failed"`},
		{udp.ServerEvent{}, "shutdown"},
	} {
		e := tc.event
		e.PeerAddress = netip.MustParseAddrPort("192.0.2.1:1234")
		e.ALPN, e.Duration, e.Confirmed, e.Session.Resumed, e.EarlyDataAccepted, e.Streams = "h3", 1200*time.Millisecond, true, true, true, 3
		want := "quic close 192.0.2.1:1234 h3 dur=1.2s confirmed=true resumed=true early=true reqs=3 cause=" + tc.cause
		if got := quicCloseLine(e); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

package main

import (
	"fmt"
	"time"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

func quicCloseLine(event udp.ServerEvent) string {
	cause := "shutdown"
	switch {
	case event.Err == quic.ErrIdle:
		cause = "idle"
	case event.Err == quic.ErrStatelessReset:
		cause = "stateless-reset"
	case event.PeerClose != nil:
		q := event.PeerClose
		cause = fmt.Sprintf("peer code=%#x frame=%#x app=%t reason=%q", q.Code, q.Frame, q.Application, q.Reason)
	case event.LocallyClosed:
		q := event.LocalClose
		cause = fmt.Sprintf("local code=%#x frame=%#x app=%t reason=%q", q.Code, q.Frame, q.Application, q.Reason)
	case event.Err != nil:
		cause = fmt.Sprintf("transport err=%q", event.Err.Error())
	}
	alpn := event.ALPN
	if alpn == "" {
		alpn = "-"
	}
	return fmt.Sprintf("quic close %s %s dur=%s confirmed=%t resumed=%t early=%t reqs=%d cause=%s",
		event.PeerAddress, alpn, event.Duration.Round(time.Millisecond), event.Confirmed, event.Session.Resumed,
		event.EarlyDataAccepted, event.Streams, cause)
}

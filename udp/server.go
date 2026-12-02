package udp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"time"

	"origin.cursor.com/marcopolo/m-quic/h3"
	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/quic"
)

// Serve runs a multi-connection listener until ctx is canceled or the
// socket fails. The socket remains owned by the caller.
func Serve(ctx context.Context, sock net.PacketConn, cfg quic.Config, files fs.FS) error {
	return ServeWithEvents(ctx, sock, cfg, files, nil)
}

// ServeHTTP3 runs an HTTP/3-only listener until ctx is canceled or the
// socket fails. The caller owns the socket.
func ServeHTTP3(ctx context.Context, sock net.PacketConn, cfg quic.Config, handler h3.Handler) error {
	return ServeHTTP3WithEvents(ctx, sock, cfg, handler, nil)
}

// ServeHTTP3WithEvents also reports connection state changes and final closes.
func ServeHTTP3WithEvents(ctx context.Context, sock net.PacketConn, cfg quic.Config, handler h3.Handler, report func(ServerEvent)) error {
	if cfg.TLS == nil || handler == nil {
		return errors.New("HTTP/3 requires a TLS configuration and handler")
	}
	cfg.TLS = cfg.TLS.Clone()
	cfg.TLS.NextProtos = []string{h3.ALPN}
	return serve(ctx, sock, cfg, nil, 64, nil, false, report, handler)
}

// ServerEvent describes a change in the observed connection state.
type ServerEvent struct {
	Socket                SocketCapabilities
	PLPMTU                int
	PeerAddress           netip.AddrPort
	PathValidated         bool
	ID                    string
	Version               uint32
	Streams               int
	BytesServed           uint64
	State                 quic.State
	Session               quic.SessionInfo
	Recovery              quic.RecoveryStats
	Sender                quic.SenderStats
	SocketSend            SocketSendStats
	Confirmed, KeyUpdated bool
	Retry                 bool
	PeerClose             *quic.PeerClose
	ALPN                  string
	EarlyDataAccepted     bool
	Duration              time.Duration // Set on the final Closed event.
	Err                   error         // Set on the final Closed event.
	LocalClose            quic.LocalClose
	LocallyClosed         bool
}

func ServeWithEvents(ctx context.Context, sock net.PacketConn, cfg quic.Config, files fs.FS, report func(ServerEvent)) error {
	return serve(ctx, sock, cfg, files, 64, nil, false, report, nil)
}

// ServeOne is the single-transfer entry point for the CLI's -once mode and benchmarks.
func ServeOne(ctx context.Context, sock net.PacketConn, tlsConfig *tls.Config, files fs.FS, obs Observer) error {
	cfg := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}
	return ServeOneWithConfig(ctx, sock, cfg, files, obs, nil)
}

// ServeOneWithConfig serves one connection with explicit transport settings.
func ServeOneWithConfig(ctx context.Context, sock net.PacketConn, cfg quic.Config, files fs.FS, obs Observer, report func(ServerEvent)) error {
	return serve(ctx, sock, cfg, files, 1, obs, true, report, nil)
}

func serve(ctx context.Context, sock net.PacketConn, cfg quic.Config, files fs.FS, capacity int, obs Observer, once bool, report func(ServerEvent), handler h3.Handler) error {
	if cfg.TLS != nil && slices.Contains(cfg.TLS.NextProtos, h3.ALPN) {
		if cfg.MaxDatagramFrameSize == 0 {
			cfg.MaxDatagramFrameSize = 65535
		}
		if cfg.EnableSessions && cfg.AllowEarlyData {
			h3.ConfigureServerSessions(&cfg)
		}
	}
	endpoint, err := quic.NewEndpoint(cfg, capacity)
	if err != nil {
		return err
	}
	wire, err := newPacketSocket(sock, netip.AddrPort{})
	if err != nil {
		return err
	}
	defer wire.close()
	sends, _ := obs.(SendObserver)
	type responder interface {
		Step(*quic.Conn) error
		Close()
		Served() int
		ServedBytes() uint64
		Complete() bool
	}
	type connection struct {
		responder    responder
		goawayQueued bool
		id           string
		event        ServerEvent
		started      quic.Time
		sendStats    *SocketSendStats
	}
	collectSocketStats := report != nil && cfg.EnableSenderStats
	apps := make(map[*quic.Conn]connection, capacity)
	start := time.Now()
	reportClosed := func(c *quic.Conn, app connection, now quic.Time) {
		if report == nil {
			return
		}
		event := app.event
		event.State, event.Duration, event.Err = quic.Closed, time.Duration(now-app.started), c.Err()
		event.ALPN, event.Confirmed = c.NegotiatedProtocol(), c.Confirmed()
		event.Session, event.EarlyDataAccepted = c.SessionInfo(), c.EarlyDataAccepted()
		event.LocalClose, event.LocallyClosed = c.LocalClose()
		event.PeerClose, _ = c.Err().(*quic.PeerClose)
		if app.sendStats != nil {
			event.Sender, _ = c.SenderStats()
			event.SocketSend = *app.sendStats
		}
		report(event)
	}
	defer func() {
		now := quic.Time(time.Since(start))
		endpoint.Close()
		for c, app := range apps {
			if app.responder != nil {
				app.responder.Close()
			}
			reportClosed(c, app, now)
		}
	}()
	var in, out batch
	var rx, tx [batchSize]quic.AddressedDatagram
	var owners [batchSize]*quic.Conn
	established, closing := false, false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := quic.Time(time.Since(start))
		if obs != nil {
			obs.Begin(Timeout)
		}
		endpoint.HandleTimeout(now)
		if obs != nil {
			obs.End(Timeout)
		}
		for c, app := range apps {
			if c.State() != quic.Active && app.responder != nil {
				app.responder.Close()
			}
			if c.State() == quic.Closed {
				reportClosed(c, app, now)
				delete(apps, c)
			}
		}
		if closing && len(apps) == 0 {
			return nil
		}
		confirmed := false
		var appErr error
		for c := range endpoint.Connections() {
			confirmed = confirmed || c.Confirmed()
			entry, seen := apps[c]
			if !seen {
				entry.started = now
			}
			if !seen && collectSocketStats {
				entry.sendStats = new(SocketSendStats)
			}
			if !seen && cfg.PathUDPPayloadLimit == 0 {
				if err := c.SetPathUDPPayloadLimit(packetRouteUDPPayload(sock, endpoint.PeerAddress(c))); err != nil {
					if once {
						return err
					}
					c.CloseWithError(now, 1, "route MTU below QUIC minimum")
				}
			}
			r := entry.responder
			if c.State() == quic.Active && (c.Ready() || c.CanSend1RTT() && c.NegotiatedProtocol() == h3.ALPN) {
				if r == nil {
					if c.NegotiatedProtocol() == h3.ALPN {
						r = &h3.Responder{Files: files, Handler: handler}
					} else {
						r = &hq.Responder{Files: files}
					}
					entry.responder = r
				}
				if http3, ok := r.(*h3.Responder); ok && handler != nil {
					http3.RemoteAddr = endpoint.PeerAddress(c)
				}
				if err := r.Step(c); err != nil {
					r.Close()
					if c.NegotiatedProtocol() == h3.ALPN {
						c.CloseWithError(now, h3.ErrorCode(err), err.Error())
						if once {
							appErr = err
						}
					} else {
						if once {
							return err
						}
						c.CloseWithError(now, 1, "hq request failed")
					}
				}
			}
			if report != nil {
				if entry.id == "" {
					entry.id = string(c.LocalID())
				}
				event := ServerEvent{Socket: wire.capabilities(), PeerAddress: endpoint.PeerAddress(c), PathValidated: c.PathValidated(), ID: entry.id, Version: c.Version(), PLPMTU: c.PLPMTU(), Retry: c.RetryValidated(), State: c.State(), Session: c.SessionInfo(), Recovery: c.RecoveryStats(), Confirmed: c.Confirmed(), KeyUpdated: c.KeyUpdateConfirmed(), ALPN: c.NegotiatedProtocol(), EarlyDataAccepted: c.EarlyDataAccepted()}
				if r != nil {
					event.Streams = r.Served()
					event.BytesServed = r.ServedBytes()
				}
				event.PeerClose, _ = c.Err().(*quic.PeerClose)
				if event != entry.event {
					entry.event = event
					if entry.sendStats != nil {
						event.Sender, _ = c.SenderStats()
						event.SocketSend = *entry.sendStats
					}
					report(event)
				}
			}
			if once && r != nil && r.Complete() && appErr == nil {
				if err := c.Err(); err != nil && !cleanPeerClose(c, err) {
					return err
				}
				http3, useH3 := r.(*h3.Responder)
				switch {
				case c.State() != quic.Active:
					closing = !c.Pending()
				case !useH3 && !c.Pending():
					c.CloseWithError(now, 0, "")
					closing = true
				case useH3 && entry.goawayQueued && http3.GoawayAcknowledged(c):
					c.CloseWithError(now, h3.NoError, "")
					closing = true
				case useH3 && !entry.goawayQueued && http3.ResponsesAcknowledged(c):
					entry.goawayQueued, err = http3.StartClose(c)
					if err != nil {
						return err
					}
				}
			}
			apps[c] = entry
		}
		for {
			out.reset()
			for i := range tx {
				tx[i].Datagram = out.packets[i]
			}
			if obs != nil {
				obs.Begin(Send)
			}
			var n int
			if collectSocketStats {
				n = endpoint.SendWithOwners(now, tx[:], owners[:])
			} else {
				n = endpoint.Send(now, tx[:])
			}
			if obs != nil {
				obs.End(Send)
			}
			for sent := 0; sent < n; {
				addr := tx[sent].Addr
				owner := owners[sent]
				end := sent
				for end < n && tx[end].Addr == addr && owners[end] == owner {
					out.packets[end] = tx[end].Datagram
					end++
				}
				if err := wire.setPeer(addr); err != nil {
					return err
				}
				if sends != nil {
					sends.ObserveSend(out.packets[sent:end])
				}
				if collectSocketStats {
					wire.sendStats = apps[owner].sendStats
				}
				if err := wire.send(out.packets[sent:end]); err != nil {
					return err
				}
				sent = end
			}
			if n < batchSize {
				break
			}
		}
		if appErr != nil {
			return appErr
		}
		if obs != nil && !established && confirmed {
			obs.Established()
			established = true
		}
		wake := time.Now().Add(100 * time.Millisecond)
		if obs != nil {
			obs.Begin(Deadline)
		}
		t := endpoint.NextTimeout()
		if obs != nil {
			obs.End(Deadline)
		}
		if t != quic.Never {
			wake = minTime(wake, start.Add(time.Duration(t)))
		}
		if err := sock.SetReadDeadline(readDeadline(ctx, wake)); err != nil {
			return err
		}
		n, err := wire.receive(&in)
		if isTimeout(err) {
			continue
		}
		if err != nil {
			return err
		}
		for i := range n {
			rx[i] = quic.AddressedDatagram{Datagram: in.packets[i], Addr: in.addresses[i]}
		}
		if obs != nil {
			obs.Begin(Receive)
		}
		endpoint.Receive(quic.Time(time.Since(start)), rx[:n])
		if obs != nil {
			obs.End(Receive)
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

package udp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"io/fs"
	"net"
	"net/netip"
	"time"

	"github.com/marco/quic/hq"
	"github.com/marco/quic/quic"
)

// Serve runs a multi-connection listener until ctx is canceled or the
// socket fails. The socket remains owned by the caller.
func Serve(ctx context.Context, sock *net.UDPConn, cfg quic.Config, files fs.FS) error {
	return serve(ctx, sock, cfg, files, 64, nil, false)
}

// ServeOne is the single-transfer entry point for the CLI's -once mode and benchmarks.
func ServeOne(ctx context.Context, sock *net.UDPConn, tlsConfig *tls.Config, files fs.FS, obs Observer) error {
	cfg := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}
	return serve(ctx, sock, cfg, files, 1, obs, true)
}

func serve(ctx context.Context, sock *net.UDPConn, cfg quic.Config, files fs.FS, capacity int, obs Observer, once bool) error {
	endpoint, err := quic.NewEndpoint(cfg, capacity)
	if err != nil {
		return err
	}
	defer endpoint.Close()
	wire, err := newSocket(sock, netip.AddrPort{})
	if err != nil {
		return err
	}
	defer wire.close()
	apps := make(map[*quic.Conn]*hq.Responder, capacity)
	start := time.Now()
	var in, out batch
	var rx, tx [batchSize]quic.AddressedDatagram
	established := false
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
		for c := range apps {
			if c.State() == quic.Closed {
				delete(apps, c)
			}
		}
		confirmed, done := false, false
		for c := range endpoint.Connections() {
			confirmed = confirmed || c.Confirmed()
			r := apps[c]
			if c.State() == quic.Active && c.Ready() {
				if r == nil {
					r = &hq.Responder{Files: files}
					apps[c] = r
				}
				if err := r.Step(c); err != nil {
					if once {
						return err
					}
					c.CloseWithError(now, 1, "hq request failed")
				}
			}
			if once && r != nil && r.Complete() && !c.Pending() {
				done = true
			}
		}
		for {
			out.reset()
			for i := range tx {
				tx[i].Datagram = out.packets[i]
			}
			if obs != nil {
				obs.Begin(Send)
			}
			n := endpoint.Send(now, tx[:])
			if obs != nil {
				obs.End(Send)
			}
			for sent := 0; sent < n; {
				addr := tx[sent].Addr
				end := sent
				for end < n && tx[end].Addr == addr {
					out.packets[end] = tx[end].Datagram
					end++
				}
				if err := wire.setPeer(addr); err != nil {
					return err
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
		if obs != nil && !established && confirmed {
			obs.Established()
			established = true
		}
		if done {
			return nil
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

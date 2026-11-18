// Package udp drives a QUIC connection using a UDP socket and a monotonic clock.
package udp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"time"

	"github.com/marco/quic/hq"
	"github.com/marco/quic/quic"
)

const batchSize = 32
const receiveSize = 2048

type batch struct {
	packets   [batchSize]quic.Datagram
	addresses [batchSize]netip.AddrPort
	storage   [batchSize][receiveSize]byte
}

func (b *batch) reset() {
	for i := range b.packets {
		b.packets[i].Data = b.storage[i][:0:quic.DatagramSize]
	}
}
func (b *batch) filter(n int, peer netip.AddrPort) []quic.Datagram {
	count := 0
	for i := 0; i < n; i++ {
		if b.addresses[i] == peer {
			b.packets[count] = b.packets[i]
			count++
		}
	}
	return b.packets[:count]
}

type Call uint8

const (
	Receive Call = iota
	Send
	Timeout
	Deadline
)

type Observer interface {
	Begin(Call)
	End(Call)
	Established()
}

// Request binds an hq request path to its response writer.
type Request struct {
	Path        string
	Destination io.Writer
}

func Fetch(ctx context.Context, sock *net.UDPConn, peer netip.AddrPort, tlsConfig *tls.Config, path string, dst io.Writer, obs Observer) error {
	return FetchMany(ctx, sock, peer, quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}, []Request{{Path: path, Destination: dst}}, obs)
}

// FetchMany opens one bidirectional stream per request on the same connection.
func FetchMany(ctx context.Context, sock *net.UDPConn, peer netip.AddrPort, cfg quic.Config, requests []Request, obs Observer) error {
	if len(requests) == 0 {
		return hq.ErrRequest
	}
	if obs != nil {
		obs.Begin(Send)
	}
	c, err := quic.NewClient(cfg)
	if obs != nil {
		obs.End(Send)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	type response struct {
		id       uint64
		finished bool
	}
	responses := make([]response, len(requests))
	var buf [32 << 10]byte
	requested := false
	remaining := len(requests)
	return run(ctx, sock, peer, c, func() (bool, error) {
		if !c.Confirmed() {
			return false, nil
		}
		if !requested {
			for i, request := range requests {
				id, err := hq.Request(c, request.Path)
				if err != nil {
					return false, err
				}
				responses[i].id = id
			}
			requested = true
		}
		for i := range responses {
			r := &responses[i]
			if r.finished {
				continue
			}
			for {
				n, fin := c.Read(r.id, buf[:])
				if n > 0 {
					if k, err := requests[i].Destination.Write(buf[:n]); err != nil {
						return false, err
					} else if k != n {
						return false, io.ErrShortWrite
					}
				}
				if fin {
					r.finished = true
					remaining--
					break
				}
				if n == 0 {
					break
				}
			}
		}
		return remaining == 0, nil
	}, obs, false)
}

// ServeOne serves a single peer on sock. The socket remains owned by the caller.
func ServeOne(ctx context.Context, sock *net.UDPConn, tlsConfig *tls.Config, files fs.FS, obs Observer) error {
	var first [receiveSize]byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sock.SetReadDeadline(readDeadline(ctx, time.Now().Add(100*time.Millisecond))); err != nil {
			return err
		}
		n, peer, err := sock.ReadFromUDPAddrPort(first[:])
		if isTimeout(err) {
			continue
		}
		if err != nil {
			return err
		}
		peer = unmap(peer)
		cfg := quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}
		if obs != nil {
			obs.Begin(Receive)
		}
		c, err := quic.NewServer(cfg, first[:n])
		if err == nil {
			err = c.Receive(0, []quic.Datagram{{Data: first[:n]}})
		}
		if obs != nil {
			obs.End(Receive)
		}
		if err != nil {
			if c != nil {
				c.Close()
			}
			continue
		}
		defer c.Close()
		r := hq.Responder{Files: files}
		return run(ctx, sock, peer, c, func() (bool, error) {
			err := r.Step(c)
			return r.Complete(c) && !c.Pending(), err
		}, obs, true)
	}
}
func unmap(p netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()) }
func readDeadline(ctx context.Context, t time.Time) time.Time {
	if d, ok := ctx.Deadline(); ok && d.Before(t) {
		return d
	}
	return t
}
func isTimeout(err error) bool { var e net.Error; return errors.As(err, &e) && e.Timeout() }

func run(ctx context.Context, sock *net.UDPConn, peer netip.AddrPort, c *quic.Conn, app func() (bool, error), obs Observer, server bool) error {
	start := time.Now()
	var in, out batch
	established := false
	peer = unmap(peer)
	wire, err := newSocket(sock, peer)
	if err != nil {
		return err
	}
	defer wire.close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if obs != nil && !established && !server && c.Confirmed() {
			obs.Established()
			established = true
		}
		done, err := app()
		if err != nil {
			return err
		}
		now := quic.Time(time.Since(start))
		if obs != nil {
			obs.Begin(Timeout)
		}
		c.HandleTimeout(now)
		if obs != nil {
			obs.End(Timeout)
		}
		for {
			out.reset()
			if obs != nil {
				obs.Begin(Send)
			}
			n := c.Send(now, out.packets[:])
			if obs != nil {
				obs.End(Send)
			}
			if n == 0 {
				break
			}
			if err := wire.send(out.packets[:n]); err != nil {
				return err
			}
			if n < batchSize {
				break
			}
		}
		if obs != nil && !established && server && c.Confirmed() {
			obs.Established()
			established = true
		}
		if c.Err() != nil {
			return c.Err()
		}
		if done {
			return nil
		}
		wake := time.Now().Add(100 * time.Millisecond)
		if obs != nil {
			obs.Begin(Deadline)
		}
		t := c.NextTimeout()
		if obs != nil {
			obs.End(Deadline)
		}
		if t != quic.Never {
			if deadline := start.Add(time.Duration(t)); deadline.Before(wake) {
				wake = deadline
			}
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
		data := in.filter(n, peer)
		now = quic.Time(time.Since(start))
		if obs != nil {
			obs.Begin(Receive)
		}
		err = c.Receive(now, data)
		if obs != nil {
			obs.End(Receive)
		}
		if err != nil {
			return err
		}
	}
}

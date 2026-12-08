// Package udp drives a QUIC connection using a UDP socket and a monotonic clock.
package udp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"quack.marcopolo.io/h3"
	"quack.marcopolo.io/hq"
	"quack.marcopolo.io/quic"
)

const batchSize = 32
const receiveSize = quic.MaxDatagramSize
const targetSocketBuffer = 7 << 20

type batch struct {
	packets   [batchSize]quic.Datagram
	addresses [batchSize]netip.AddrPort
	storage   [batchSize][receiveSize]byte
}

func (b *batch) reset() {
	for i := range b.packets {
		b.packets[i].Data = b.storage[i][:0]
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

// SendObserver optionally observes nonempty outgoing datagram batches.
// The datagram buffers are only valid during the call.
type SendObserver interface {
	ObserveSend([]quic.Datagram)
}

// Request binds a request path to its response writer.
type Request struct {
	Path        string
	Destination io.Writer
	// Complete runs once after FIN, including for an empty response.
	// A reset or non-200 HTTP/3 response skips Complete.
	Complete func() error
}

func Fetch(ctx context.Context, sock net.PacketConn, peer netip.AddrPort, tlsConfig *tls.Config, path string, dst io.Writer, obs Observer) error {
	return FetchMany(ctx, sock, peer, quic.Config{TLS: tlsConfig, Random: rand.Reader, WallTime: time.Now()}, []Request{{Path: path, Destination: dst}}, obs)
}

// SocketCapabilities reports the enabled UDP offloads and the actual socket
// buffer sizes in bytes. A zero size means it could not be read.
type SocketCapabilities struct {
	GSO, GRO                  bool
	ReceiveBuffer, SendBuffer int
}

// SocketSendStats counts Linux sendmsg/sendmmsg EAGAIN waits and successful
// UDP_SEGMENT batches. The plain net.UDPConn path hides its poller waits.
type SocketSendStats struct {
	EAGAINWaits  uint64 `json:"send_eagain_waits"`
	GSOBatches   uint64 `json:"gso_batches"`
	GSODatagrams uint64 `json:"gso_datagrams"`
}

// ClientEvent describes a connection attempt when the fetch driver exits.
type ClientEvent struct {
	Socket                                                   SocketCapabilities
	PLPMTU                                                   int
	ID                                                       string
	Version                                                  uint32
	Streams                                                  int
	Session                                                  quic.SessionInfo
	Recovery                                                 quic.RecoveryStats
	Sender                                                   quic.SenderStats
	SocketSend                                               SocketSendStats
	Confirmed, Retry, KeyUpdateInitiated, KeyUpdateConfirmed bool
}

// FetchOptions configure a client invocation.
type FetchOptions struct {
	// Authority overrides the HTTP/3 :authority. It defaults to the TLS server
	// name, or the peer address when no TLS server name was configured.
	Authority        string
	Report           func(ClientEvent)
	WaitForPeerClose bool
	// ReturnAfterClose skips the closing period after transmitting a local
	// close. It has no effect when WaitForPeerClose is set.
	ReturnAfterClose                    bool
	UpdateKeys                          bool
	RequireResumption, RequireEarlyData bool
}

// FetchMany opens one bidirectional stream per request on the same connection.
// A reset response is reported as an error after the other requests finish.
func FetchMany(ctx context.Context, sock net.PacketConn, peer netip.AddrPort, cfg quic.Config, requests []Request, obs Observer) error {
	return FetchManyWithOptions(ctx, sock, peer, cfg, requests, obs, FetchOptions{})
}

func FetchManyWithOptions(ctx context.Context, sock net.PacketConn, peer netip.AddrPort, cfg quic.Config, requests []Request, obs Observer, options FetchOptions) error {
	if len(requests) == 0 {
		return hq.ErrRequest
	}
	if obs != nil {
		obs.Begin(Send)
	}
	var http3 *h3.Client
	if cfg.TLS != nil && slices.Contains(cfg.TLS.NextProtos, h3.ALPN) {
		cfg.AllowEarlyData = false
		authority := options.Authority
		if authority == "" {
			authority = cfg.TLS.ServerName
		}
		if authority == "" {
			authority = peer.String()
		}
		http3 = &h3.Client{Authority: authority}
		if cfg.MaxDatagramFrameSize == 0 {
			cfg.MaxDatagramFrameSize = 65535
		}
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
	var h3Responses []h3.Response
	var buf [32 << 10]byte
	requested, first := 0, 0
	remaining := len(requests)
	aborted := 0
	var responseErr error
	updateKeys := options.UpdateKeys
	var capabilities *SocketCapabilities
	var socketSend *SocketSendStats
	if options.Report != nil {
		capabilities = new(SocketCapabilities)
		if cfg.EnableSenderStats {
			socketSend = new(SocketSendStats)
		}
		defer func() {
			sender, _ := c.SenderStats()
			event := ClientEvent{Socket: *capabilities, ID: string(c.LocalID()), Version: c.Version(), PLPMTU: c.PLPMTU(), Streams: requested - remaining - aborted,
				Session: c.SessionInfo(), Recovery: c.RecoveryStats(), Confirmed: c.Confirmed(), Retry: c.RetryReceived(),
				KeyUpdateInitiated: options.UpdateKeys && !updateKeys, KeyUpdateConfirmed: c.KeyUpdateConfirmed(), Sender: sender}
			if socketSend != nil {
				event.SocketSend = *socketSend
			}
			options.Report(event)
		}()
	}
	if cfg.PathUDPPayloadLimit == 0 {
		if err := c.SetPathUDPPayloadLimit(packetRouteUDPPayload(sock, unmap(peer))); err != nil {
			return err
		}
	}
	err = run(ctx, sock, peer, c, func() (bool, error) {
		if !c.Ready() && !c.EarlyReady() {
			return false, nil
		}
		if c.Ready() && options.RequireResumption && !c.SessionInfo().Resumed {
			return false, errors.New("QUIC session did not resume")
		}
		if c.Ready() && options.RequireEarlyData && !c.SessionInfo().EarlyData {
			return false, errors.New("QUIC 0-RTT data was not sent and accepted")
		}
		useH3 := c.NegotiatedProtocol() == h3.ALPN
		if useH3 {
			if h3Responses == nil {
				h3Responses = make([]h3.Response, len(requests))
			}
			if err := http3.Step(c); err != nil {
				return false, err
			}
		}
		if updateKeys && requested > 0 {
			updated, err := c.UpdateKeys()
			if err != nil {
				return false, err
			}
			updateKeys = !updated
		}
		for i := first; i < requested; i++ {
			r := &responses[i]
			if r.finished {
				continue
			}
			if code, reset, _ := c.StreamReset(r.id); reset {
				if responseErr == nil {
					if useH3 {
						responseErr = fmt.Errorf("h3: response for %q aborted (application error %#x)", requests[i].Path, code)
					} else {
						responseErr = fmt.Errorf("hq: response for %q reset by peer (application error %#x)", requests[i].Path, code)
					}
				}
				r.finished = true
				remaining--
				aborted++
				continue
			}
			if useH3 {
				resp := &h3Responses[i]
				fin, err := resp.Read(c, r.id, buf[:], requests[i].Destination)
				if err != nil {
					return false, err
				}
				if !fin {
					continue
				}
				if status := resp.Status(); status != 200 {
					if responseErr == nil {
						responseErr = &h3.StatusError{Path: requests[i].Path, Status: status}
					}
					aborted++
				} else if complete := requests[i].Complete; complete != nil {
					if err := complete(); err != nil {
						return false, err
					}
				}
				*resp = h3.Response{}
				r.finished = true
				remaining--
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
					if complete := requests[i].Complete; complete != nil {
						if err := complete(); err != nil {
							return false, err
						}
					}
					r.finished = true
					remaining--
					break
				}
				if n == 0 {
					break
				}
			}
		}
		for first < requested && responses[first].finished {
			first++
		}
		for requested < len(requests) {
			var id uint64
			var err error
			if useH3 {
				id, err = http3.Request(c, requests[requested].Path)
			} else {
				id, err = hq.Request(c, requests[requested].Path)
			}
			if errors.Is(err, quic.ErrStream) {
				break
			}
			if err != nil {
				return false, err
			}
			responses[requested].id = id
			requested++
		}
		if remaining == 0 && options.UpdateKeys && (updateKeys || !c.KeyUpdateConfirmed()) {
			if c.State() != quic.Active {
				return false, errors.New("QUIC key update was not confirmed")
			}
			return false, nil
		}
		return remaining == 0, nil
	}, http3, obs, options, capabilities, socketSend)
	if err != nil {
		return err
	}
	return responseErr
}

func unmap(p netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()) }
func readDeadline(ctx context.Context, t time.Time) time.Time {
	if d, ok := ctx.Deadline(); ok && d.Before(t) {
		return d
	}
	return t
}
func isTimeout(err error) bool {
	e, ok := timeoutError(err)
	return ok && e.Timeout()
}

// Match errors.As traversal order, including the first match in a joined error.
func timeoutError(err error) (net.Error, bool) {
	for err != nil {
		if e, ok := err.(net.Error); ok {
			return e, true
		}
		if custom, ok := err.(interface{ As(any) bool }); ok {
			if e, ok := asTimeoutError(custom); ok {
				return e, true
			}
		}
		switch wrapped := err.(type) {
		case interface{ Unwrap() error }:
			err = wrapped.Unwrap()
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				if e, ok := timeoutError(child); ok {
					return e, true
				}
			}
			return nil, false
		default:
			return nil, false
		}
	}
	return nil, false
}

func asTimeoutError(custom interface{ As(any) bool }) (net.Error, bool) {
	// Only user-defined As methods need an addressable interface target.
	var e net.Error
	ok := custom.As(&e)
	return e, ok
}

// ErrActiveMigrationDisabled is returned when the peer forbids a local address change.
var ErrActiveMigrationDisabled = errors.New("udp: peer disabled active migration")

func localAddress(sock net.PacketConn) (netip.AddrPort, string) {
	switch addr := sock.LocalAddr().(type) {
	case *net.UDPAddr:
		return unmap(addr.AddrPort()), ""
	case nil:
		return netip.AddrPort{}, ""
	default:
		return netip.AddrPort{}, addr.String()
	}
}

func run(ctx context.Context, sock net.PacketConn, peer netip.AddrPort, c *quic.Conn, app func() (bool, error), http3 *h3.Client, obs Observer, options FetchOptions, capabilities *SocketCapabilities, socketSend *SocketSendStats) error {
	start := time.Now()
	var in, out batch
	established, completed, goawayQueued := false, false, false
	peer = unmap(peer)
	initialLocal, initialLocalName := localAddress(sock)
	wire, err := newPacketSocket(sock, peer)
	if err != nil {
		return err
	}
	defer wire.close()
	wire.sendStats = socketSend
	if capabilities != nil {
		defer func() { *capabilities = wire.capabilities() }()
	}
	sends, _ := obs.(SendObserver)
	for {
		if err := ctx.Err(); err != nil {
			if completed && !options.WaitForPeerClose {
				return nil
			}
			return err
		}
		if obs != nil && !established && c.Confirmed() {
			obs.Established()
			established = true
		}
		useH3 := c.NegotiatedProtocol() == h3.ALPN
		var appErr error
		if !completed && (c.State() != quic.Closing || c.Err() == nil) {
			completed, appErr = app()
		} else if completed && useH3 {
			appErr = http3.Step(c)
		}
		now := quic.Time(time.Since(start))
		if appErr != nil {
			if !useH3 || c.State() != quic.Active {
				return appErr
			}
			c.CloseWithError(now, h3.ErrorCode(appErr), appErr.Error())
		}
		if completed && useH3 && !goawayQueued && c.State() == quic.Active {
			goawayQueued, err = http3.StartClose(c)
			if err != nil {
				return err
			}
		}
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
			if sends != nil {
				sends.ObserveSend(out.packets[:n])
			}
			if c.PeerDisableActiveMigration() {
				if addr, name := localAddress(sock); addr != initialLocal || name != initialLocalName {
					return ErrActiveMigrationDisabled
				}
			}
			if err := wire.send(out.packets[:n]); err != nil {
				return err
			}
			if n < batchSize {
				break
			}
		}
		if appErr != nil {
			return appErr
		}
		if c.State() == quic.Closed {
			if completed && (!options.WaitForPeerClose || cleanPeerClose(c, c.Err())) {
				return nil
			}
			return c.Err()
		}
		if completed && !options.WaitForPeerClose {
			switch c.State() {
			case quic.Active:
				if !useH3 {
					c.CloseWithError(now, 0, "")
					continue
				}
				if goawayQueued && http3.GoawayAcknowledged(c) {
					c.CloseWithError(now, h3.NoError, "")
					continue
				}
			case quic.Closing:
				if options.ReturnAfterClose && !c.Pending() {
					return nil
				}
			}
		}
		if err := c.Err(); err != nil {
			if !completed || !cleanPeerClose(c, err) {
				return err
			}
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
		// Send a queued CONNECTION_CLOSE before returning a local receive error.
		if err != nil && c.State() != quic.Closing {
			return err
		}
	}
}

func cleanPeerClose(c *quic.Conn, err error) bool {
	var close *quic.PeerClose
	return errors.As(err, &close) && (close.Code == 0 || c.NegotiatedProtocol() == h3.ALPN && close.Application && close.Code == h3.NoError)
}

package quic

import (
	"bytes"
	"math/rand"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
)

const (
	goodputPayload = 10 << 20
	propagation    = 15e6       // ns, each way
	bottleneck     = 10_000_000 // bits/s, full duplex
	queuePackets   = 25         // waiting packets, excluding the one in service
)

type linkPacket struct {
	departure Time
	data      []byte
}

type goodputLink struct {
	packets             []linkPacket
	delivered, departed int
	egress              Time
	drops, sent         int
	dropEvery           int
}

func (l *goodputLink) send(now Time, data []byte) {
	l.sent++
	for l.departed < len(l.packets) && l.packets[l.departed].departure <= now {
		l.departed++
	}
	if len(l.packets)-l.departed >= queuePackets+1 || l.dropEvery != 0 && l.sent%l.dropEvery == 0 {
		l.drops++
		return
	}
	// Account for the IPv4 and UDP headers at the bottleneck.
	serialization := Time((len(data) + 28) * 8 * (1_000_000_000 / bottleneck))
	l.egress = max(now, l.egress) + serialization
	l.packets = append(l.packets, linkPacket{l.egress, bytes.Clone(data)})
}

func (l *goodputLink) next() Time {
	if l.delivered == len(l.packets) {
		return Never
	}
	return l.packets[l.delivered].departure + propagation
}

func (l *goodputLink) receive(now Time) Datagram {
	if l.next() > now {
		return Datagram{}
	}
	p := &l.packets[l.delivered]
	d := Datagram{Data: p.data}
	p.data = nil
	l.delivered++
	return d
}

func TestRunnerGoodput(t *testing.T) {
	for _, tc := range []struct {
		name      string
		small     bool
		dropEvery int
	}{
		{name: "default"},
		{name: "small_initial", small: true},
		{name: "periodic_loss", dropEvery: 900},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientTLS, serverTLS, err := testutil.TLS()
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{TLS: clientTLS, Random: rand.New(rand.NewSource(1))}
			if tc.small {
				cfg.InitialMaxData, cfg.InitialMaxStreamData = 64<<10, 32<<10
			}
			client, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			serverCfg := Config{TLS: serverTLS, Random: rand.New(rand.NewSource(2))}
			var server *Conn
			defer func() {
				if server != nil {
					server.Close()
				}
			}()

			var now, started Time
			var links [2]goodputLink
			var wire [32][DatagramSize]byte
			var batch [32]Datagram
			var id uint64
			payload := make([]byte, goodputPayload)
			dst := make([]byte, len(payload))
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			var written, read, acks int
			var streamWindow, connWindow, streamLimitAt, connLimitAt uint64

			for now < 60e9 {
				if d := links[0].receive(now); d.Data != nil {
					if server == nil {
						server, err = NewServer(serverCfg, d.Data)
						if err != nil {
							t.Fatal(err)
						}
					}
					if err := server.Receive(now, []Datagram{d}); err != nil {
						t.Fatal(err)
					}
				}
				if d := links[1].receive(now); d.Data != nil {
					if err := client.Receive(now, []Datagram{d}); err != nil {
						t.Fatal(err)
					}
				}
				if started == 0 && server != nil && client.Confirmed() && server.Confirmed() &&
					!client.Pending() && !server.Pending() && links[0].next() == Never && links[1].next() == Never {
					started = now
					links[1].dropEvery = tc.dropEvery
					id, err = client.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					s := client.streamFor(id)
					streamLimitAt, streamWindow = s.localLimit, s.localLimit
					connLimitAt, connWindow = client.localData, client.localData
					if _, err := client.Write(id, []byte("GET /file\r\n"), true); err != nil {
						t.Fatal(err)
					}
				}

				if started != 0 {
					s := client.streamFor(id)
					if server.StreamOpen(id) && written < len(payload) {
						var req [32]byte
						server.Read(id, req[:])
						end := min(len(payload), written+server.WriteCapacity(id))
						if _, err := server.Write(id, payload[written:end], end == len(payload)); err != nil {
							t.Fatal(err)
						}
						written = end
					}
					n, fin := client.Read(id, dst[read:])
					read += n
					if s.localLimit != streamLimitAt && s.opened {
						streamLimitAt = s.localLimit
						streamWindow = s.localLimit - s.read
					}
					if client.localData != connLimitAt {
						connLimitAt = client.localData
						connWindow = client.localData - client.consumed
					}
					if fin {
						if read != len(payload) || !bytes.Equal(payload, dst) {
							t.Fatalf("downloaded %d incorrect bytes", read)
						}
						elapsed := now - started
						mbps := float64(read*8) * 1000 / float64(elapsed)
						loss := links[0].drops + links[1].drops
						t.Logf("goodput=%.9f Mbit/s elapsed_ns=%d bytes=%d lost=%d client_ack_packets=%d stream_window=%d connection_window=%d",
							mbps, elapsed, read, loss, acks, streamWindow, connWindow)
						if tc.dropEvery == 0 && mbps < 8.5 {
							t.Errorf("goodput %.3f Mbit/s is below 8.5 Mbit/s", mbps)
						}
						if tc.dropEvery != 0 && loss == 0 {
							t.Error("loss pattern did not drop any packets")
						}
						return
					}
				}

				deadline := Never
				for from, c := range []*Conn{client, server} {
					if c == nil {
						continue
					}
					for i := range batch {
						batch[i].Data = wire[i][:0]
					}
					c.HandleTimeout(now)
					pn := c.spaces[2].next
					n := c.Send(now, batch[:])
					if err := c.Err(); err != nil {
						t.Fatal(err)
					}
					for _, d := range batch[:n] {
						if from == 0 && started != 0 {
							// Established client datagrams carry one 1-RTT packet.
							// ACK-only packets are absent from the in-flight list.
							if carriesACK(&c.spaces[2], pn) {
								acks++
							}
							pn++
						}
						links[from].send(now, d.Data)
					}
					deadline = min(deadline, c.NextTimeout())
				}
				next := min(deadline, links[0].next(), links[1].next())
				if next <= now || next == Never {
					t.Fatalf("event loop stalled at %d, next %d, downloaded %d bytes", now, next, read)
				}
				now = next
			}
			t.Fatalf("transfer timed out after %d bytes", read)
		})
	}
}

func carriesACK(s *space, pn uint64) bool {
	for i := s.active - 1; i >= 0; i-- {
		p := &s.sent[i]
		if p.pn <= pn {
			return p.pn < pn || p.ackThrough != 0
		}
	}
	return true
}

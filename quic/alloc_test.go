package quic

import (
	"bytes"
	"crypto/tls"
	"testing"
)

func TestSteadyStateAllocs(t *testing.T) {
	t.Run("default", func(t *testing.T) { testSteadyStateAllocs(t, false) })
	t.Run("sender_stats", func(t *testing.T) { testSteadyStateAllocs(t, true) })
}

func testSteadyStateAllocs(t *testing.T, stats bool) {
	for _, suite := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			const ringSize = 64 << 10
			newPeer := func() *Conn {
				c := &Conn{
					ready: true, confirmed: true, validated: true, peerData: streamLimit, peerStream: streamLimit,
					scratch:  make([]byte, DatagramSize),
					peerBidi: 1, cubicState: cubicState{cwnd: 10 * DatagramSize, ssthresh: 1 << 30, recoveryStart: -1, cubicEpoch: -1},
					idlePeriod: 30e9, idleAt: 30e9, streamCapacity: ringSize, streamWindow: ringSize, connWindow: streamLimit, localData: streamLimit,
					maxDataSent: streamLimit,
				}
				if stats {
					c.senderStats = new(senderStats)
				}
				c.streams = c.inlineStreams[:]
				c.spaces[0].discarded = true
				c.spaces[1].discarded = true
				secret := make([]byte, 48)
				if err := c.spaces[2].rx.init(suite, secret); err != nil {
					t.Fatal(err)
				}
				if err := c.spaces[2].tx.init(suite, secret); err != nil {
					t.Fatal(err)
				}
				if _, err := c.OpenStream(); err != nil {
					t.Fatal(err)
				}
				return c
			}
			tx, rx := newPeer(), newPeer()
			rx.srtt = 20000 // Match the simulated round trip for ACK bundling.
			var wire [8][DatagramSize]byte
			var batch [8]Datagram
			var ack [1]Datagram
			var ackWire [DatagramSize]byte
			payload := make([]byte, 950*5)
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			var read [950 * 5]byte
			now := Time(1)
			pinged := false
			pump := func(drop bool) {
				for i := range batch {
					batch[i].Data = wire[i][:0]
				}
				ack[0].Data = ackWire[:0]
				now = max(now, tx.pacing.next)
				n := tx.Send(now, batch[:])
				start := 0
				if drop {
					start = 1
				}
				if n <= start {
					t.Fatal("no data packets")
				}
				if err := rx.Receive(now+10000, batch[start:n]); err != nil {
					t.Fatal(err)
				}
				ackTime := now + 10000
				n = rx.Send(ackTime, ack[:])
				if n == 0 {
					ackTime += localMaxAckDelay
					if rx.NextTimeout() != ackTime {
						t.Fatal("missing delayed ACK deadline")
					}
					n = rx.Send(ackTime, ack[:])
				}
				if n != 1 {
					t.Fatal("missing ACK")
				}
				s := &rx.spaces[2]
				if s.active != 0 && s.sent[s.active-1].pn == s.next-1 && s.sent[s.active-1].body.kind == 1 {
					pinged = true
				}
				if err := tx.Receive(ackTime+10000, ack[:n]); err != nil {
					t.Fatal(err)
				}
				now = ackTime + 20000
			}
			allocs := testing.AllocsPerRun(100, func() {
				// Reset only the fixture's congestion window so each iteration sends five
				// new packets. Drop one to exercise loss detection and CUBIC recovery.
				tx.cwnd = 10 * DatagramSize
				tx.pacing = pacer{}
				if _, err := tx.Write(0, payload, false); err != nil {
					t.Fatal(err)
				}
				pump(true)
				if tx.spaces[2].retries != 1 {
					t.Fatal("gap did not trigger loss detection")
				}
				tx.HandleTimeout(now)
				pump(false)
				n, _ := rx.Read(0, read[:])
				if n != len(payload) || !bytes.Equal(read[:], payload) {
					t.Fatal("bad stream data")
				}
			})
			t.Logf("%.0f allocations per send, loss, retransmit, receive and ACK cycle", allocs)
			if allocs != 0 {
				t.Fatalf("steady state allocated %.2f times", allocs)
			}
			if !pinged {
				t.Fatal("allocation test did not send an ACK bundled with a PING")
			}
			if s, ok := tx.SenderStats(); ok != stats || stats && (s.PacketsLost == 0 || s.PeakBytesInFlight == 0) {
				t.Fatalf("sender stats enabled=%t, expected %t, stats %+v", ok, stats, s)
			}
		})
	}
}

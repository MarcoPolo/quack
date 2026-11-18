//go:build linux

package udp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

func TestLinuxSocketBatch(t *testing.T) {
	open := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	a, b := open(), open()
	from, to := a.LocalAddr().(*net.UDPAddr).AddrPort(), b.LocalAddr().(*net.UDPAddr).AddrPort()
	tx, err := newSocket(a, to)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.close()
	rx, err := newSocket(b, from)
	if err != nil {
		t.Fatal(err)
	}
	defer rx.close()
	verify := func(out []quic.Datagram) {
		t.Helper()
		var in batch
		for seen := 0; seen < len(out); {
			n, err := rx.receive(&in)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < n; i++ {
				if seen >= len(out) || in.addresses[i] != from || !bytes.Equal(in.packets[i].Data, out[seen].Data) {
					t.Fatalf("wrong datagram at index %d", seen)
				}
				seen++
			}
		}
	}
	t.Run("mmsg", func(t *testing.T) {
		if !tx.sendBatch || !rx.recvBatch {
			t.Skip("batch syscalls unavailable")
		}
		out := []quic.Datagram{{Data: bytes.Repeat([]byte{1}, 80)}, {Data: bytes.Repeat([]byte{2}, 300)}}
		for pending := out; len(pending) > 0; {
			n, err := tx.sendMessages(pending)
			if unsupported(err) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			pending = pending[n:]
		}
		verify(out)
	})
	t.Run("GSO_GRO", func(t *testing.T) {
		if !tx.gso || !rx.gro {
			t.Skip("UDP segmentation or coalescing unavailable")
		}
		out := []quic.Datagram{{Data: bytes.Repeat([]byte{3}, 600)}, {Data: bytes.Repeat([]byte{4}, 600)}}
		if err := tx.sendGSO(out, 600); unsupported(err) {
			t.Skip(err)
		} else if err != nil {
			t.Fatal(err)
		}
		verify(out)
	})
	t.Run("plain_fallback", func(t *testing.T) {
		tx.gso, tx.sendBatch, rx.recvBatch = false, false, false
		out := []quic.Datagram{{Data: []byte("plain UDP")}}
		if err := tx.send(out); err != nil {
			t.Fatal(err)
		}
		verify(out)
	})
}

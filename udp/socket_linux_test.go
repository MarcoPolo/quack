//go:build linux

package udp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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
	t.Run("oversized_datagram", func(t *testing.T) {
		good := []quic.Datagram{{Data: []byte("after EMSGSIZE")}}
		out := append([]quic.Datagram{{Data: make([]byte, 65536)}}, good...)
		if err := tx.send(out); err != nil {
			t.Fatal(err)
		}
		verify(good)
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

func TestLinuxSocketPathMTU(t *testing.T) {
	nic, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		network                         string
		ip                              net.IP
		level, discover, probe, headers int
	}{
		{"udp4", net.IPv4(127, 0, 0, 1), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE, 28},
		{"udp6", net.IPv6loopback, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE, 48},
	} {
		t.Run(tc.network, func(t *testing.T) {
			conn, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip})
			if err != nil {
				if tc.network == "udp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer conn.Close()
			peer := conn.LocalAddr().(*net.UDPAddr).AddrPort()
			wire, err := newSocket(conn, unmap(peer))
			if err != nil {
				t.Fatal(err)
			}
			defer wire.close()
			var mode int
			var sockErr error
			if err := wire.raw.Control(func(fd uintptr) {
				mode, sockErr = unix.GetsockoptInt(int(fd), tc.level, tc.discover)
			}); err != nil {
				t.Fatal(err)
			}
			if sockErr != nil || mode != tc.probe {
				t.Fatalf("MTU discovery mode %d, error %v; want %d", mode, sockErr, tc.probe)
			}
			mtu := nic.MTU
			if tc.network == "udp4" {
				mtu = min(mtu, 65535) // IPv4 Total Length includes the IP header.
			}
			if got, want := routeUDPPayload(conn, unmap(peer)), mtu-tc.headers; got != want {
				t.Fatalf("route UDP payload %d; want %d", got, want)
			}
		})
	}
}

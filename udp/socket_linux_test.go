//go:build linux

package udp

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"quack.marcopolo.io/quic"
)

func TestLinuxSocketBuffers(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadBuffer(16 << 20); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteBuffer(targetSocketBuffer); err != nil {
		t.Fatal(err)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	sizes := func() (receive, send int) {
		t.Helper()
		var readErr, writeErr error
		err := raw.Control(func(fd uintptr) {
			receive, readErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
			send, writeErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		})
		if err != nil || readErr != nil || writeErr != nil {
			t.Fatalf("read socket buffers: %v, %v, %v", err, readErr, writeErr)
		}
		return receive, send
	}
	_, targetSend := sizes()
	if err := conn.SetWriteBuffer(8 << 10); err != nil {
		t.Fatal(err)
	}
	beforeReceive, beforeSend := sizes()
	s, err := newPacketSocket(conn, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	receive, send := sizes()
	if c := s.capabilities(); c.ReceiveBuffer != receive || c.SendBuffer != send {
		t.Fatalf("socket reports %+v, want receive=%d send=%d", c, receive, send)
	}
	if receive < beforeReceive || beforeReceive >= targetSocketBuffer && receive != beforeReceive {
		t.Fatalf("receive buffer changed from %d to %d", beforeReceive, receive)
	}
	if send < max(targetSend, beforeSend) {
		t.Fatalf("send buffer is %d, want at least the supported target %d (was %d)", send, targetSend, beforeSend)
	}
}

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

func TestLinuxSocketAlloc(t *testing.T) {
	for _, mode := range []string{"sendmmsg", "sendmmsg_GRO", "GSO"} {
		t.Run(mode, func(t *testing.T) {
			a, b := allocLoopback(t), allocLoopback(t)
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
			if !tx.sendBatch || !rx.recvBatch {
				t.Skip("batch syscalls unavailable")
			}
			if mode == "sendmmsg" && rx.gro {
				var sockErr error
				if err := rx.raw.Control(func(fd uintptr) {
					sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0)
				}); err != nil {
					t.Fatal(err)
				}
				if sockErr != nil {
					t.Fatal(sockErr)
				}
				rx.gro = false
			}
			if mode == "sendmmsg_GRO" && !rx.gro {
				t.Skip("UDP GRO unavailable")
			}
			if err := b.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			out := []quic.Datagram{{Data: bytes.Repeat([]byte{1}, 600)}, {Data: bytes.Repeat([]byte{2}, 600)}}
			var in batch
			exchange := func() error {
				if mode == "GSO" {
					if err := tx.sendGSO(out, len(out[0].Data)); err != nil {
						return err
					}
				} else {
					for pending := out; len(pending) > 0; {
						n, err := tx.sendMessages(pending)
						if err != nil {
							return err
						}
						pending = pending[n:]
					}
				}
				for seen := 0; seen < len(out); {
					n, err := rx.receive(&in)
					if err != nil {
						return err
					}
					for i := 0; i < n; i++ {
						if seen >= len(out) || in.addresses[i] != from || !bytes.Equal(in.packets[i].Data, out[seen].Data) {
							t.Fatalf("unexpected datagram at index %d", seen)
						}
						seen++
					}
				}
				return nil
			}
			if err := exchange(); unsupported(err) {
				t.Skip(err)
			} else if err != nil {
				t.Fatal(err)
			}
			if allocs := testing.AllocsPerRun(100, func() {
				if err := exchange(); err != nil {
					t.Fatal(err)
				}
			}); allocs != 0 {
				t.Fatalf("allocations per exchange = %g, want 0", allocs)
			}
		})
	}
}

func TestLinuxSocketDeadlineAlloc(t *testing.T) {
	conn := allocLoopback(t)
	s, err := newSocket(conn, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if !s.recvBatch {
		t.Skip("batch receive unavailable")
	}
	var in batch
	// A future deadline lets the read hit EAGAIN and park in the poller.
	if allocs := testing.AllocsPerRun(30, func() {
		if err := s.setReadDeadline(time.Now().Add(200 * time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		n, err := s.receive(&in)
		if n != 0 || !isTimeout(err) {
			t.Fatalf("receive = (%d, %v), want timeout", n, err)
		}
	}); allocs != 0 {
		t.Fatalf("allocations per deadline = %g, want 0", allocs)
	}
}

func TestLinuxSocketScopedAddressAlloc(t *testing.T) {
	nic, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("fe80::1")
	var raw unix.RawSockaddrAny
	addr := (*unix.RawSockaddrInet6)(unsafe.Pointer(&raw))
	addr.Family, addr.Addr, addr.Scope_id = unix.AF_INET6, ip.As16(), uint32(nic.Index)
	peer := netip.AddrPortFrom(ip.WithZone(nic.Name), 4433)
	other := netip.AddrPortFrom(peer.Addr(), 4434)
	networkPort(&addr.Port, peer.Port())
	s := linuxSocket{ipv6: true}
	if allocs := testing.AllocsPerRun(100, func() {
		if got := s.address(&raw); got != peer {
			t.Fatalf("address = %v, want %v", got, peer)
		}
		if err := s.setPeer(peer); err != nil {
			t.Fatal(err)
		}
		if err := s.setPeer(other); err != nil {
			t.Fatal(err)
		}
		to := (*unix.RawSockaddrInet6)(unsafe.Pointer(&s.to))
		if to.Scope_id != addr.Scope_id || readPort(&to.Port) != other.Port() {
			t.Fatalf("destination = %+v, want %v", to, other)
		}
	}); allocs != 0 {
		t.Fatalf("allocations per scoped address cycle = %g, want 0", allocs)
	}
}

func allocLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

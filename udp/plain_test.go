package udp

import (
	"net"
	"net/netip"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

type allocationPacketConn struct {
	net.PacketConn
	from, to net.Addr
}

func (c *allocationPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, c.from, nil
}

func (c *allocationPacketConn) WriteTo(b []byte, to net.Addr) (int, error) {
	c.to = to
	return len(b), nil
}

func TestPlainPacketSocketAllocs(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.1:12345")
	second := netip.MustParseAddrPort("[2001:db8::1]:12345")
	conn := &allocationPacketConn{from: net.UDPAddrFromAddrPort(first)}
	socket, err := newPacketSocket(conn, first)
	if err != nil {
		t.Fatal(err)
	}
	buffer := &batch{}
	out := []quic.Datagram{{Data: []byte{1}}}
	if allocs := testing.AllocsPerRun(100, func() {
		for _, peer := range [...]netip.AddrPort{second, first} {
			if err := socket.setPeer(peer); err != nil {
				t.Fatal(err)
			}
			if err := socket.send(out); err != nil {
				t.Fatal(err)
			}
			if got := unmap(conn.to.(*net.UDPAddr).AddrPort()); got != peer {
				t.Fatalf("write destination %v, want %v", got, peer)
			}
			if n, err := socket.receive(buffer); err != nil || n != 1 || buffer.addresses[0] != first {
				t.Fatalf("receive got %d datagrams from %v, error %v", n, buffer.addresses[0], err)
			}
		}
	}); allocs != 0 {
		t.Fatalf("allocations per exchange: %v", allocs)
	}
}

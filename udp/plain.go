package udp

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

type plainSocket struct {
	conn *net.UDPConn
	peer netip.AddrPort
}

func (s *plainSocket) setPeer(peer netip.AddrPort) error {
	s.peer = peer
	return nil
}

func (s *plainSocket) send(out []quic.Datagram) error {
	for _, d := range out {
		var err error
		if s.conn.RemoteAddr() != nil {
			_, err = s.conn.Write(d.Data)
		} else {
			_, err = s.conn.WriteToUDPAddrPort(d.Data, s.peer)
		}
		if errors.Is(err, syscall.EMSGSIZE) {
			d.ReportTooLarge()
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *plainSocket) receive(in *batch) (int, error) {
	n, peer, err := s.conn.ReadFromUDPAddrPort(in.storage[0][:])
	if err != nil {
		return 0, err
	}
	in.addresses[0] = unmap(peer)
	in.packets[0].Data = in.storage[0][:n]
	return 1, nil
}

func (s *plainSocket) close() {}

type packetSocket interface {
	setPeer(netip.AddrPort) error
	send([]quic.Datagram) error
	receive(*batch) (int, error)
	close()
}

func newPacketSocket(conn net.PacketConn, peer netip.AddrPort) (packetSocket, error) {
	if udp, ok := conn.(*net.UDPConn); ok {
		return newSocket(udp, peer)
	}
	socket := &plainPacketSocket{conn: conn}
	socket.setPeer(peer)
	return socket, nil
}

func packetRouteUDPPayload(conn net.PacketConn, peer netip.AddrPort) int {
	if udp, ok := conn.(*net.UDPConn); ok {
		return routeUDPPayload(udp, peer)
	}
	return 0
}

type plainPacketSocket struct {
	conn net.PacketConn
	peer *net.UDPAddr
	// PacketConn may retain the address after WriteTo returns. Cache
	// immutable addresses and bound the storage used by changing peers.
	peers [64]struct {
		key  netip.AddrPort
		addr *net.UDPAddr
	}
	current netip.AddrPort
	next    int
}

func (s *plainPacketSocket) setPeer(peer netip.AddrPort) error {
	if peer == s.current {
		return nil
	}
	s.current = peer
	for _, entry := range s.peers {
		if entry.key == peer {
			s.peer = entry.addr
			return nil
		}
	}
	addr := net.UDPAddrFromAddrPort(peer)
	s.peers[s.next].key = peer
	s.peers[s.next].addr = addr
	s.next = (s.next + 1) % len(s.peers)
	s.peer = addr
	return nil
}

func (s *plainPacketSocket) send(out []quic.Datagram) error {
	for _, d := range out {
		n, err := s.conn.WriteTo(d.Data, s.peer)
		if errors.Is(err, syscall.EMSGSIZE) {
			d.ReportTooLarge()
			continue
		}
		if err != nil {
			return err
		}
		if n != len(d.Data) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *plainPacketSocket) receive(in *batch) (int, error) {
	n, addr, err := s.conn.ReadFrom(in.storage[0][:])
	if err != nil {
		return 0, err
	}
	var peer netip.AddrPort
	if udp, ok := addr.(*net.UDPAddr); ok {
		peer = udp.AddrPort()
	} else {
		peer, err = netip.ParseAddrPort(addr.String())
		if err != nil {
			return 0, err
		}
	}
	in.addresses[0] = unmap(peer)
	in.packets[0].Data = in.storage[0][:n]
	return 1, nil
}

func (s *plainPacketSocket) close() {}

package udp

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"quack.marcopolo.io/quic"
)

type plainSocket struct {
	conn      *net.UDPConn
	peer      netip.AddrPort
	generic   *plainPacketSocket
	buffers   SocketCapabilities
	sendStats *SocketSendStats
}

func (s *plainSocket) setPeer(peer netip.AddrPort) error {
	if s.generic != nil {
		s.generic.setPeer(peer)
		return nil
	}
	s.peer = peer
	return nil
}

func (s *plainSocket) send(out []quic.Datagram) error {
	if s.generic != nil {
		return s.generic.send(out)
	}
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
	if s.generic != nil {
		return s.generic.receive(in)
	}
	n, peer, err := s.conn.ReadFromUDPAddrPort(in.storage[0][:])
	if err != nil {
		return 0, err
	}
	in.addresses[0] = unmap(peer)
	in.packets[0].Data = in.storage[0][:n]
	return 1, nil
}

func (s *plainSocket) setReadDeadline(deadline time.Time) error {
	if s.generic != nil {
		return s.generic.conn.SetReadDeadline(deadline)
	}
	return s.conn.SetReadDeadline(deadline)
}

func (s *plainSocket) close() {}

func (s *plainSocket) capabilities() SocketCapabilities { return s.buffers }

func newPlainPacketSocket(conn net.PacketConn, peer netip.AddrPort) plainSocket {
	socket := &plainPacketSocket{conn: conn}
	socket.setPeer(peer)
	return plainSocket{generic: socket}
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

func (s *plainPacketSocket) setPeer(peer netip.AddrPort) {
	if peer == s.current {
		return
	}
	s.current = peer
	for _, entry := range s.peers {
		if entry.key == peer {
			s.peer = entry.addr
			return
		}
	}
	addr := net.UDPAddrFromAddrPort(peer)
	s.peers[s.next].key = peer
	s.peers[s.next].addr = addr
	s.next = (s.next + 1) % len(s.peers)
	s.peer = addr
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

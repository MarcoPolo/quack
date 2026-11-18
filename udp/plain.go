package udp

import (
	"errors"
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

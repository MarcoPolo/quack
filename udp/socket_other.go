//go:build !linux

package udp

import (
	"net"
	"net/netip"
)

func newPacketSocket(conn net.PacketConn, peer netip.AddrPort) (*plainSocket, error) {
	if udp, ok := conn.(*net.UDPConn); ok {
		return newSocket(udp, peer)
	}
	socket := newPlainPacketSocket(conn, peer)
	return &socket, nil
}

func newSocket(conn *net.UDPConn, peer netip.AddrPort) (*plainSocket, error) {
	return &plainSocket{conn: conn, peer: peer}, nil
}

func routeUDPPayload(_ *net.UDPConn, _ netip.AddrPort) int { return 0 }

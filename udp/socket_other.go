//go:build !linux

package udp

import (
	"net"
	"net/netip"
)

func newSocket(conn *net.UDPConn, peer netip.AddrPort) (*plainSocket, error) {
	return &plainSocket{conn: conn, peer: peer}, nil
}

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
	receive, send := socketBufferSizes(conn)
	if receive < targetSocketBuffer {
		_ = conn.SetReadBuffer(targetSocketBuffer)
	}
	if send < targetSocketBuffer {
		_ = conn.SetWriteBuffer(targetSocketBuffer)
	}
	receive, send = socketBufferSizes(conn)
	return &plainSocket{conn: conn, peer: peer, buffers: SocketCapabilities{ReceiveBuffer: receive, SendBuffer: send}}, nil
}

func routeUDPPayload(_ *net.UDPConn, _ netip.AddrPort) int { return 0 }

//go:build unix && !linux

package udp

import (
	"net"

	"golang.org/x/sys/unix"
)

func socketBufferSizes(conn *net.UDPConn) (receive, send int) {
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			receive, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
			send, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		})
	}
	return receive, send
}

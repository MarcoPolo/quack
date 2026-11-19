package udp

import (
	"net"

	"golang.org/x/sys/windows"
)

func socketBufferSizes(conn *net.UDPConn) (receive, send int) {
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			receive, _ = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
			send, _ = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
		})
	}
	return receive, send
}

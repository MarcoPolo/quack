//go:build !unix && !windows

package udp

import "net"

func socketBufferSizes(*net.UDPConn) (receive, send int) { return 0, 0 }

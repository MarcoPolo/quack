//go:build linux

package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"quack.marcopolo.io/quic"
)

const groBufferSize = 64 << 10
const maxGSOPayload = 65507

type multiHeader struct {
	header unix.Msghdr
	length uint32
	// Struct alignment supplies the trailing padding on 64-bit kernels.
}
type linuxSocket struct {
	plainSocket
	raw                            syscall.RawConn
	readRaw, deadlineRaw           syscall.RawConn
	deadlineFile                   *os.File
	readFn, writeFn, gsoFn         func(uintptr) bool
	readResult, writeResult        syscallResult
	sendCount                      int
	gsoHeader                      unix.Msghdr
	gsoControl                     [32]byte
	to                             unix.RawSockaddrAny
	toLen                          uint32
	sendBatch, recvBatch, gso, gro bool
	ipv6                           bool
	zonesByIndex                   map[uint32]string
	zonesByName                    map[string]uint32
	sendVec                        [batchSize]unix.Iovec
	sendHeaders                    [batchSize]multiHeader
	vec                            [batchSize]unix.Iovec
	messages                       [batchSize]multiHeader
	from                           [batchSize]unix.RawSockaddrAny
	oob                            [batchSize][96]byte
	groData                        [batchSize][]byte
	cursor, queued, offset         int
}

type syscallResult struct {
	n     uintptr
	errno syscall.Errno
}

func (r syscallResult) result(err error) (int, error) {
	if err != nil {
		return 0, err
	}
	if r.errno != 0 {
		return 0, r.errno
	}
	return int(r.n), nil
}

func newPacketSocket(conn net.PacketConn, peer netip.AddrPort) (*linuxSocket, error) {
	if udp, ok := conn.(*net.UDPConn); ok {
		return newSocket(udp, peer)
	}
	return &linuxSocket{plainSocket: newPlainPacketSocket(conn, peer)}, nil
}

func newSocket(conn *net.UDPConn, peer netip.AddrPort) (*linuxSocket, error) {
	s := &linuxSocket{plainSocket: plainSocket{conn: conn, peer: peer}}
	raw, err := conn.SyscallConn()
	if err != nil {
		return s, nil
	}
	var ipv6 bool
	var dfErr error
	var familyKnown bool
	if err := raw.Control(func(fd uintptr) {
		s.buffers.ReceiveBuffer = raiseSocketBuffer(int(fd), unix.SO_RCVBUF, unix.SO_RCVBUFFORCE)
		s.buffers.SendBuffer = raiseSocketBuffer(int(fd), unix.SO_SNDBUF, unix.SO_SNDBUFFORCE)
		addr, _ := unix.Getsockname(int(fd))
		switch addr.(type) {
		case *unix.SockaddrInet4:
			familyKnown = true
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
			dfErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		case *unix.SockaddrInet6:
			familyKnown = true
			ipv6 = true
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
			dfErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
			if only, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); dfErr == nil && err == nil && only == 0 {
				dfErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
			}
		}
	}); err != nil || !familyKnown {
		return s, nil
	}
	if dfErr != nil {
		return nil, dfErr
	}
	s.ipv6 = ipv6
	if err := s.setPeer(peer); err != nil {
		return nil, err
	}
	s.raw, s.readRaw = raw, raw
	s.readFn, s.writeFn, s.gsoFn = s.recvMmsg, s.sendMmsg, s.sendGSOMessage
	raw.Control(func(fd uintptr) {
		s.gro = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil
	})
	s.sendBatch, s.recvBatch, s.gso = true, true, true
	// The file's RawConn returns the poller's deadline error directly.
	// The UDPConn's RawConn allocates a net.OpError on every expiration.
	if file, err := conn.File(); err == nil {
		if deadlineRaw, err := file.SyscallConn(); err == nil && file.SetReadDeadline(time.Time{}) == nil {
			s.deadlineFile, s.deadlineRaw = file, deadlineRaw
		} else {
			file.Close()
		}
	}
	if s.gro {
		for i := range s.groData {
			s.groData[i] = make([]byte, groBufferSize)
		}
	}
	return s, nil
}

func raiseSocketBuffer(fd, option, force int) int {
	size, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
	if err != nil {
		return 0
	}
	if size >= targetSocketBuffer {
		return size
	}
	// Linux doubles the requested size for kernel overhead. Like quic-go,
	// request 7 MiB and use the reported size to check the minimum.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, option, targetSocketBuffer)
	size, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
	if size < targetSocketBuffer {
		// This requires CAP_NET_ADMIN. Keep the clamped size if denied.
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, force, targetSocketBuffer); err == nil {
			size, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
		}
	}
	return size
}
func (s *linuxSocket) setPeer(peer netip.AddrPort) error {
	if s.generic != nil {
		return s.plainSocket.setPeer(peer)
	}
	if !peer.IsValid() || s.peer == peer && s.toLen != 0 {
		return nil
	}
	if s.ipv6 {
		var zone uint32
		if name := peer.Addr().Zone(); name != "" {
			zone = s.zonesByName[name]
			if zone == 0 {
				nic, err := net.InterfaceByName(name)
				if err != nil {
					return err
				}
				zone = uint32(nic.Index)
				s.cacheZone(zone, name)
			}
		}
		ip := peer.Addr().As16()
		addr := (*unix.RawSockaddrInet6)(unsafe.Pointer(&s.to))
		addr.Family = unix.AF_INET6
		addr.Addr = ip
		addr.Scope_id = zone
		networkPort(&addr.Port, peer.Port())
		s.toLen = unix.SizeofSockaddrInet6
	} else {
		if !peer.Addr().Is4() {
			return unix.EAFNOSUPPORT
		}
		ip := peer.Addr().As4()
		addr := (*unix.RawSockaddrInet4)(unsafe.Pointer(&s.to))
		addr.Family = unix.AF_INET
		addr.Addr = ip
		networkPort(&addr.Port, peer.Port())
		s.toLen = unix.SizeofSockaddrInet4
	}
	s.peer = peer
	return nil
}

// Interface names and indices are stable for the lifetime of a scoped path.
func (s *linuxSocket) cacheZone(index uint32, name string) {
	if s.zonesByIndex == nil {
		s.zonesByIndex = make(map[uint32]string)
		s.zonesByName = make(map[string]uint32)
	}
	s.zonesByIndex[index] = name
	s.zonesByName[name] = index
}

func networkPort(dst *uint16, port uint16) {
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(dst))[:], port)
}
func readPort(src *uint16) uint16 { return binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(src))[:]) }
func (s *linuxSocket) address(raw *unix.RawSockaddrAny) netip.AddrPort {
	switch raw.Addr.Family {
	case unix.AF_INET:
		a := (*unix.RawSockaddrInet4)(unsafe.Pointer(raw))
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), readPort(&a.Port))
	case unix.AF_INET6:
		a := (*unix.RawSockaddrInet6)(unsafe.Pointer(raw))
		ip := netip.AddrFrom16(a.Addr).Unmap()
		if a.Scope_id != 0 {
			name := s.zonesByIndex[a.Scope_id]
			if name == "" {
				if nic, err := net.InterfaceByIndex(int(a.Scope_id)); err == nil {
					name = nic.Name
					s.cacheZone(a.Scope_id, name)
				}
			}
			ip = ip.WithZone(name)
		}
		return netip.AddrPortFrom(ip, readPort(&a.Port))
	default:
		return netip.AddrPort{}
	}
}
func unsupported(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EIO) || errors.Is(err, unix.EPERM)
}
func (s *linuxSocket) send(out []quic.Datagram) error {
	for len(out) > 0 {
		size := len(out[0].Data)
		n := 1
		for n < min(len(out), batchSize, maxGSOPayload/size) && len(out[n].Data) == size {
			n++
		}
		if s.gso && n > 1 && s.conn.RemoteAddr() == nil {
			if err := s.sendGSO(out[:n], size); err == nil {
				if stats := s.sendStats; stats != nil {
					stats.GSOBatches++
					stats.GSODatagrams += uint64(n)
				}
				out = out[n:]
				continue
			} else if unsupported(err) {
				s.gso = false
			} else if !errors.Is(err, unix.EMSGSIZE) {
				return err
			}
		}
		if !s.sendBatch {
			return s.plainSocket.send(out)
		}
		n, err := s.sendMessages(out)
		if unsupported(err) {
			s.sendBatch = false
			continue
		}
		if errors.Is(err, unix.EMSGSIZE) {
			out[0].ReportTooLarge()
			out = out[1:]
			continue
		}
		if err != nil {
			return err
		}
		out = out[n:]
	}
	return nil
}
func (s *linuxSocket) sendGSO(out []quic.Datagram, size int) error {
	oob := s.gsoControl[:]
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.SetLen(unix.CmsgLen(2))
	h.Level = unix.IPPROTO_UDP
	h.Type = unix.UDP_SEGMENT
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(size))
	// Gather equal-size datagrams into one UDP_SEGMENT message.
	for i, d := range out {
		s.sendVec[i].Base = &d.Data[0]
		s.sendVec[i].SetLen(len(d.Data))
	}
	s.gsoHeader = unix.Msghdr{
		Name: (*byte)(unsafe.Pointer(&s.to)), Namelen: s.toLen,
		Iov: &s.sendVec[0], Control: &oob[0],
	}
	s.gsoHeader.SetIovlen(len(out))
	s.gsoHeader.SetControllen(unix.CmsgSpace(2))
	err := s.raw.Write(s.gsoFn)
	_, err = s.writeResult.result(err)
	clear(s.sendVec[:len(out)])
	return err
}

func (s *linuxSocket) sendGSOMessage(fd uintptr) bool {
	_, _, s.writeResult.errno = unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&s.gsoHeader)), unix.MSG_DONTWAIT)
	runtime.KeepAlive(s)
	return s.sendReady()
}

func (s *linuxSocket) sendReady() bool {
	if s.writeResult.errno == unix.EAGAIN {
		if s.sendStats != nil {
			s.sendStats.EAGAINWaits++
		}
		return false
	}
	return s.writeResult.errno != unix.EINTR
}

func (s *linuxSocket) sendMessages(out []quic.Datagram) (int, error) {
	for i, d := range out {
		s.sendVec[i].Base = &d.Data[0]
		s.sendVec[i].SetLen(len(d.Data))
		h := unix.Msghdr{Name: (*byte)(unsafe.Pointer(&s.to)), Namelen: s.toLen, Iov: &s.sendVec[i]}
		h.SetIovlen(1)
		s.sendHeaders[i] = multiHeader{header: h}
	}
	s.sendCount = len(out)
	err := s.raw.Write(s.writeFn)
	clear(s.sendVec[:len(out)])
	return s.writeResult.result(err)
}
func (s *linuxSocket) receive(in *batch) (int, error) {
	for {
		if s.cursor < s.queued {
			if n := s.unpack(in); n > 0 {
				return n, nil
			}
		}
		if !s.recvBatch {
			if s.gro {
				if err := s.raw.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0) }); err != nil {
					return 0, err
				}
				s.gro = false
			}
			if s.raw == nil {
				return s.plainSocket.receive(in)
			}
			n, oobn, _, peer, err := s.conn.ReadMsgUDPAddrPort(in.storage[0][:], s.oob[0][:])
			if err != nil {
				return 0, err
			}
			ecn, _ := receiveControl(s.oob[0][:oobn])
			in.addresses[0] = unmap(peer)
			in.packets[0] = quic.Datagram{Data: in.storage[0][:n], ECN: ecn}
			return 1, nil
		}
		for i := range s.vec {
			p := in.storage[i][:]
			if s.gro {
				p = s.groData[i]
			}
			s.vec[i].Base = &p[0]
			s.vec[i].SetLen(len(p))
			h := unix.Msghdr{Name: (*byte)(unsafe.Pointer(&s.from[i])), Namelen: unix.SizeofSockaddrAny, Iov: &s.vec[i]}
			h.SetIovlen(1)
			h.Control = &s.oob[i][0]
			h.SetControllen(len(s.oob[i]))
			s.messages[i] = multiHeader{header: h}
		}
		err := s.readRaw.Read(s.readFn)
		n, err := s.readResult.result(err)
		if err != nil {
			if !isTimeout(err) && unsupported(err) {
				s.recvBatch = false
				continue
			}
			return 0, err
		}
		s.cursor, s.queued, s.offset = 0, n, 0
	}
}
func receiveControl(oob []byte) (ecn quic.ECN, stride int) {
	for len(oob) >= unix.CmsgLen(0) {
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			break
		}
		switch {
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_TOS && len(data) >= 1:
			ecn = quic.ECN(data[0] & 3)
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_TCLASS && len(data) >= 4:
			ecn = quic.ECN(binary.NativeEndian.Uint32(data) & 3)
		case h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_GRO && len(data) >= 2:
			stride = int(binary.NativeEndian.Uint16(data))
		}
		oob = rest
	}
	return
}

func (s *linuxSocket) unpack(in *batch) int {
	n := 0
	for n < batchSize && s.cursor < s.queued {
		i := s.cursor
		m := &s.messages[i]
		size := int(m.length)
		if size == 0 || m.header.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			s.cursor++
			s.offset = 0
			continue
		}
		ecn, groStride := receiveControl(s.oob[i][:m.header.Controllen])
		var p []byte
		stride := size
		if s.gro {
			p = s.groData[i][:size]
			if groStride > 0 {
				stride = groStride
			}
		}
		if !s.gro {
			p = in.storage[i][:size]
		}
		peer := s.address(&s.from[i])
		for n < batchSize && s.offset < size {
			end := min(size, s.offset+stride)
			in.addresses[n] = peer
			in.packets[n] = quic.Datagram{Data: p[s.offset:end], ECN: ecn}
			n++
			s.offset = end
		}
		if s.offset == size {
			s.cursor++
			s.offset = 0
		}
	}
	return n
}
func (s *linuxSocket) recvMmsg(fd uintptr) bool {
	s.readResult.n, _, s.readResult.errno = unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&s.messages[0])), batchSize, unix.MSG_DONTWAIT, 0, 0)
	runtime.KeepAlive(s)
	return s.readResult.errno != unix.EAGAIN && s.readResult.errno != unix.EINTR
}

func (s *linuxSocket) sendMmsg(fd uintptr) bool {
	s.writeResult.n, _, s.writeResult.errno = unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&s.sendHeaders[0])), uintptr(s.sendCount), unix.MSG_DONTWAIT, 0, 0)
	runtime.KeepAlive(s)
	return s.sendReady()
}

func (s *linuxSocket) setReadDeadline(deadline time.Time) error {
	// Keep the caller's socket deadline in sync for the plain receive fallback
	// and check for closure of the original descriptor on each driver iteration.
	if err := s.plainSocket.setReadDeadline(deadline); err != nil {
		return err
	}
	if s.recvBatch && s.deadlineFile != nil {
		if err := s.deadlineFile.SetReadDeadline(deadline); err != nil {
			return err
		}
		s.readRaw = s.deadlineRaw
	}
	return nil
}

func (s *linuxSocket) close() {
	if s.deadlineFile != nil {
		s.deadlineFile.Close()
	}
	if s.gro {
		s.raw.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0) })
	}
}

func (s *linuxSocket) capabilities() SocketCapabilities {
	caps := s.plainSocket.capabilities()
	caps.GSO = s.gso && s.conn.RemoteAddr() == nil
	caps.GRO = s.gro
	return caps
}

// routeUDPPayload queries the route selected for the peer without connecting a
// shared listener. Preserve a specifically bound source address.
func routeUDPPayload(conn *net.UDPConn, peer netip.AddrPort) int {
	if !peer.IsValid() {
		return 0
	}
	level, opt, header := unix.IPPROTO_IPV6, unix.IPV6_MTU, 48
	network := "udp6"
	if peer.Addr().Is4() {
		level, opt, header = unix.IPPROTO_IP, unix.IP_MTU, 28
		network = "udp4"
	}
	route := conn
	if conn.RemoteAddr() == nil {
		local := *conn.LocalAddr().(*net.UDPAddr)
		local.Port = 0
		if local.IP.IsUnspecified() {
			local.IP, local.Zone = nil, ""
		}
		var err error
		route, err = net.DialUDP(network, &local, net.UDPAddrFromAddrPort(peer))
		if err != nil {
			return 0
		}
		defer route.Close()
	}
	raw, err := route.SyscallConn()
	if err != nil {
		return 0
	}
	var mtu int
	err = raw.Control(func(fd uintptr) {
		mtu, _ = unix.GetsockoptInt(int(fd), level, opt)
	})
	if err != nil || mtu <= header {
		return 0
	}
	return mtu - header
}

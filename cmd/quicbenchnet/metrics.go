//go:build linux

package main

import (
	"errors"
	"math"
	"net"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"origin.cursor.com/marcopolo/m-quic/quic"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

type cpuTime struct {
	UserNS int64 `json:"cpu_user_ns"`
	SysNS  int64 `json:"cpu_sys_ns"`
}

func processCPU() (cpuTime, error) {
	var usage unix.Rusage
	err := unix.Getrusage(unix.RUSAGE_SELF, &usage)
	return cpuTime{UserNS: usage.Utime.Nano(), SysNS: usage.Stime.Nano()}, err
}

func childCPU(usage *syscall.Rusage) cpuTime {
	return cpuTime{UserNS: usage.Utime.Nano(), SysNS: usage.Stime.Nano()}
}

func (end cpuTime) since(start cpuTime) cpuTime {
	return cpuTime{UserNS: end.UserNS - start.UserNS, SysNS: end.SysNS - start.SysNS}
}

type SocketSample struct {
	GSO               bool `json:"gso"`
	GRO               bool `json:"gro"`
	ECN               bool `json:"ecn"` // socket receives IP ECN bits
	IPv4MTUDiscover   *int `json:"ip_mtu_discover,omitempty"`
	IPv6MTUDiscover   *int `json:"ipv6_mtu_discover,omitempty"`
	UDPPayloadCeiling int  `json:"udp_payload_ceiling_bytes"`
	ReceiveBuffer     int  `json:"so_rcvbuf_bytes"`
	SendBuffer        int  `json:"so_sndbuf_bytes"`
}

func socketMetrics(sock *net.UDPConn, gso, gro bool, ceiling int) (SocketSample, error) {
	sample := SocketSample{GSO: gso, GRO: gro, UDPPayloadCeiling: ceiling}
	raw, err := sock.SyscallConn()
	if err != nil {
		return sample, err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		get := func(level, option int) int {
			value, err := unix.GetsockoptInt(int(fd), level, option)
			if err != nil {
				optionErr = errors.Join(optionErr, err)
			}
			return value
		}
		if sock.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().Is4() {
			mode := get(unix.IPPROTO_IP, unix.IP_MTU_DISCOVER)
			sample.IPv4MTUDiscover = &mode
			sample.ECN = get(unix.IPPROTO_IP, unix.IP_RECVTOS) != 0
		} else {
			mode := get(unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER)
			sample.IPv6MTUDiscover = &mode
			sample.ECN = get(unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS) != 0
		}
		sample.ReceiveBuffer = get(unix.SOL_SOCKET, unix.SO_RCVBUF)
		sample.SendBuffer = get(unix.SOL_SOCKET, unix.SO_SNDBUF)
	})
	return sample, errors.Join(err, optionErr)
}

type readySample struct {
	Type string   `json:"type"`
	Impl string   `json:"impl"`
	Addr string   `json:"addr"`
	Argv []string `json:"argv,omitempty"`
}

type connectionSample struct {
	Type   string        `json:"type"`
	Impl   string        `json:"impl"`
	Bytes  uint64        `json:"bytes"`
	PLPMTU int           `json:"plpmtu_bytes,omitempty"`
	Sender *senderSample `json:"sender,omitempty"`
	cpuTime
	*SocketSample
}

type senderSample struct {
	quic.SenderStats
	quic.RecoveryStats
	udp.SocketSendStats
}

type clientSample struct {
	connectionSample
	Run         int      `json:"run"`
	Mode        string   `json:"mode"`
	WallNS      int64    `json:"wall_ns"`
	HandshakeNS *int64   `json:"handshake_ns,omitempty"`
	GoodputGbps float64  `json:"goodput_gbit_s"`
	Argv        []string `json:"argv,omitempty"`
}

type distribution struct {
	Median   float64 `json:"median"`
	Min      float64 `json:"min"`
	Max      float64 `json:"max"`
	Stddev   float64 `json:"stddev"`
	Variance float64 `json:"variance"`
}

type clientSummary struct {
	Type            string            `json:"type"`
	Impl            string            `json:"impl"`
	Mode            string            `json:"mode"`
	Bytes           uint64            `json:"bytes"`
	Runs            int               `json:"runs"`
	Goodput         distribution      `json:"goodput_gbit_s"`
	MedianCPUUserNS float64           `json:"median_cpu_user_ns"`
	MedianCPUSysNS  float64           `json:"median_cpu_sys_ns"`
	Handshake       *handshakeSummary `json:"handshake,omitempty"`
}

type handshakeSummary struct {
	MedianNS float64 `json:"median_ns"`
	P90NS    float64 `json:"p90_ns"`
	P99NS    float64 `json:"p99_ns"`
	ConnsSec float64 `json:"connections_per_second"`
}

func median(sorted []float64) float64 {
	return (sorted[(len(sorted)-1)/2] + sorted[len(sorted)/2]) / 2
}

func summarize(samples []clientSample, elapsed time.Duration) clientSummary {
	goodput := make([]float64, len(samples))
	handshake := make([]float64, len(samples))
	user := make([]float64, len(samples))
	sys := make([]float64, len(samples))
	var sum float64
	for i, s := range samples {
		goodput[i] = s.GoodputGbps
		if s.HandshakeNS != nil {
			handshake[i] = float64(*s.HandshakeNS)
		}
		user[i], sys[i] = float64(s.UserNS), float64(s.SysNS)
		sum += s.GoodputGbps
	}
	mean := sum / float64(len(samples))
	var squares float64
	for _, g := range goodput {
		squares += (g - mean) * (g - mean)
	}
	slices.Sort(goodput)
	slices.Sort(user)
	slices.Sort(sys)
	n := len(samples)
	variance := squares / float64(n)
	summary := clientSummary{
		Type: "summary", Impl: samples[0].Impl, Mode: samples[0].Mode, Bytes: samples[0].Bytes, Runs: n,
		Goodput:         distribution{Median: median(goodput), Min: goodput[0], Max: goodput[n-1], Stddev: math.Sqrt(variance), Variance: variance},
		MedianCPUUserNS: median(user), MedianCPUSysNS: median(sys),
	}
	if summary.Mode == "handshake" {
		slices.Sort(handshake)
		summary.Handshake = &handshakeSummary{
			MedianNS: median(handshake), P90NS: handshake[n-n/10-1], P99NS: handshake[n-n/100-1],
			ConnsSec: float64(n) / elapsed.Seconds(),
		}
	}
	return summary
}

//go:build linux

// Package perfcount measures retired userspace instructions on the caller's thread.
package perfcount

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

type Counter struct{ fd int }

// Open must be called with the measured goroutine locked to its OS thread.
func Open() (*Counter, error) {
	return open(0, 0)
}

// OpenProcess attaches before the target creates threads.
func OpenProcess(pid int) (*Counter, error) {
	return open(pid, unix.PerfBitInherit|unix.PerfBitInheritStat)
}

func open(pid int, extra uint64) (*Counter, error) {
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_HARDWARE,
		Config:      unix.PERF_COUNT_HW_INSTRUCTIONS,
		Bits:        unix.PerfBitDisabled | unix.PerfBitPinned | unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv | extra,
		Read_format: unix.PERF_FORMAT_TOTAL_TIME_ENABLED | unix.PERF_FORMAT_TOTAL_TIME_RUNNING,
	}
	attr.Size = uint32(unsafe.Sizeof(attr))
	fd, err := unix.PerfEventOpen(&attr, pid, -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("perf_event_open(PERF_COUNT_HW_INSTRUCTIONS): %w", err)
	}
	return &Counter{fd: fd}, nil
}

func (c *Counter) Begin() error {
	if err := unix.IoctlSetInt(c.fd, unix.PERF_EVENT_IOC_RESET, 0); err != nil {
		return fmt.Errorf("perf reset: %w", err)
	}
	if err := unix.IoctlSetInt(c.fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		return fmt.Errorf("perf enable: %w", err)
	}
	return nil
}
func (c *Counter) End() (uint64, error) {
	if err := unix.IoctlSetInt(c.fd, unix.PERF_EVENT_IOC_DISABLE, 0); err != nil {
		return 0, fmt.Errorf("perf disable: %w", err)
	}
	var values [24]byte
	n, err := unix.Read(c.fd, values[:])
	if err != nil {
		return 0, fmt.Errorf("perf read: %w", err)
	}
	if n != len(values) {
		return 0, fmt.Errorf("perf read returned %d bytes, expected %d", n, len(values))
	}
	enabled := binary.NativeEndian.Uint64(values[8:16])
	running := binary.NativeEndian.Uint64(values[16:24])
	if running == 0 || running != enabled {
		return 0, fmt.Errorf("perf event did not run for the full enabled interval (running %d ns, enabled %d ns)", running, enabled)
	}
	return binary.NativeEndian.Uint64(values[:8]), nil
}
func (c *Counter) Close() { unix.Close(c.fd) }

//go:build !linux

package perfcount

import "errors"

type Counter struct{}

var errUnavailable = errors.New("perf_event_open requires Linux")

func Open() (*Counter, error)         { return nil, errUnavailable }
func (*Counter) Begin() error         { return errUnavailable }
func (*Counter) End() (uint64, error) { return 0, errUnavailable }
func (*Counter) Close()               {}

func OpenProcess(int) (*Counter, error) { return nil, errUnavailable }

package udp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
)

type testNetError bool

func (e testNetError) Error() string   { return "test network error" }
func (e testNetError) Timeout() bool   { return bool(e) }
func (e testNetError) Temporary() bool { return false }

type testAsError struct{}

func (testAsError) Error() string { return "custom As error" }
func (testAsError) As(target any) bool {
	if e, ok := target.(*net.Error); ok {
		*e = testNetError(true)
		return true
	}
	return false
}

func TestIsTimeoutAlloc(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"deadline", os.ErrDeadlineExceeded, true},
		{"net_error", testNetError(true), true},
		{"wrapped_deadline", fmt.Errorf("read: %w", os.ErrDeadlineExceeded), true},
		{"wrapped_net_error", fmt.Errorf("read: %w", testNetError(true)), true},
		{"non_timeout", errors.New("other"), false},
		{"joined", errors.Join(errors.New("other"), os.ErrDeadlineExceeded), true},
		{"first_net_error", errors.Join(testNetError(false), os.ErrDeadlineExceeded), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if allocs := testing.AllocsPerRun(100, func() {
				if got := isTimeout(tc.err); got != tc.want {
					t.Fatalf("isTimeout(%v) = %v, want %v", tc.err, got, tc.want)
				}
			}); allocs != 0 {
				t.Fatalf("allocations per call = %g, want 0", allocs)
			}
		})
	}
}

func TestIsTimeoutCustomAs(t *testing.T) {
	if !isTimeout(fmt.Errorf("read: %w", testAsError{})) {
		t.Fatal("expected timeout from custom As method")
	}
}

package quic

import "testing"

func TestReceiveWindowGrowth(t *testing.T) {
	var update receiveWindowUpdate
	window := uint64(32 << 10)
	for _, step := range []struct {
		now, rtt Time
		want     uint64
	}{
		{0, 10, 32 << 10},
		{19, 10, 64 << 10},
		{39, 10, 64 << 10},
		{40, 0, 64 << 10},
		{41, 10, 96 << 10},
		{42, 10, 96 << 10},
	} {
		window = update.grow(step.now, step.rtt, window, 96<<10)
		if window != step.want {
			t.Fatalf("at %d: window = %d, want %d", step.now, window, step.want)
		}
	}
}

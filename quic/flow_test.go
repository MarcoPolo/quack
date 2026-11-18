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

func TestReceiveWindowGrowthAllocs(t *testing.T) {
	c := &Conn{
		streamCapacity: 4096, streamWindow: 1024, currentConnWindow: 1024,
		maxStreamWindow: 4096, maxConnWindow: 8192, srtt: 30e6,
	}
	c.streams = c.inlineStreams[:]
	s := c.initStream(0)
	var dst [2048]byte
	allocs := testing.AllocsPerRun(100, func() {
		c.now = 0
		c.localData, c.consumed, c.currentConnWindow = 1024, 0, 1024
		c.connWindowUpdate = receiveWindowUpdate{}
		s.read, s.localLimit, s.window = 0, 1024, 1024
		s.windowUpdate = receiveWindowUpdate{}
		s.recv = ranges{}
		for _, end := range []uint64{512, 1024, 2048, 4096} {
			s.recv.add(0, end)
			c.now += 30e6
			c.Read(0, dst[:])
		}
		if s.window != 4096 || c.currentConnWindow != 8192 {
			t.Fatalf("windows = %d, %d", s.window, c.currentConnWindow)
		}
	})
	if allocs != 0 {
		t.Fatalf("window growth allocated %.2f times", allocs)
	}
}

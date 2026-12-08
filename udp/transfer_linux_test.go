//go:build linux

package udp

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"runtime"
	"testing"
	"testing/fstest"
	"time"

	"quack.marcopolo.io/h3"
	"quack.marcopolo.io/hq"
	"quack.marcopolo.io/internal/testutil"
	"quack.marcopolo.io/quic"
)

type transferMallocs struct {
	bytes         int
	start, end    int
	before, after runtime.MemStats
}

func (w *transferMallocs) Write(p []byte) (int, error) {
	previous := w.bytes
	w.bytes += len(p)
	if previous < w.start && w.bytes >= w.start {
		runtime.ReadMemStats(&w.before)
	}
	if previous < w.end && w.bytes >= w.end {
		runtime.ReadMemStats(&w.after)
	}
	return len(p), nil
}

func TestBulkTransferAlloc(t *testing.T) {
	for _, proto := range []string{hq.ALPN, h3.ALPN} {
		t.Run(proto, func(t *testing.T) {
			const MiB = 1 << 20
			const packetSize = 1452
			clientTLS, serverTLS, err := testutil.TLS()
			if err != nil {
				t.Fatal(err)
			}
			clientTLS.NextProtos, serverTLS.NextProtos = []string{proto}, []string{proto}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			server, client := allocLoopback(t), allocLoopback(t)
			files := fstest.MapFS{"file": &fstest.MapFile{Data: make([]byte, 12*MiB)}}
			done := make(chan error, 1)
			go func() {
				done <- Serve(ctx, server, quic.Config{TLS: serverTLS, Random: rand.Reader, MaxUDPPayloadSize: packetSize}, files)
			}()
			w := transferMallocs{start: 2 * MiB, end: 10 * MiB}
			err = FetchManyWithOptions(ctx, client, server.LocalAddr().(*net.UDPAddr).AddrPort(),
				quic.Config{TLS: clientTLS, Random: rand.Reader, MaxUDPPayloadSize: packetSize},
				[]Request{{Path: "/file", Destination: &w}}, nil, FetchOptions{ReturnAfterClose: true})
			cancel()
			if serveErr := <-done; !errors.Is(serveErr, context.Canceled) {
				t.Fatalf("serve: %v", serveErr)
			}
			if err != nil || w.bytes != 12*MiB {
				t.Fatalf("fetch = (%d bytes, %v)", w.bytes, err)
			}
			// The middle 8 MiB includes both drivers. Allow a small constant
			// for runtime work plus 0.01 allocations per minimum data packet.
			mallocs := w.after.Mallocs - w.before.Mallocs
			if limit := uint64(16 + (w.end-w.start)/packetSize/100); mallocs > limit {
				t.Fatalf("mallocs in the middle 8 MiB = %d, limit %d", mallocs, limit)
			}
		})
	}
}

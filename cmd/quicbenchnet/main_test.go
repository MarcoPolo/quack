//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("uses real loopback UDP sockets")
	}
	_, quiclyErr := exec.LookPath(quiclyBinary())
	for _, server := range []string{implQuack, quicGo, quicly} {
		for _, client := range []string{implQuack, quicGo, quicly} {
			t.Run(client+"_to_"+server, func(t *testing.T) {
				if (server == quicly || client == quicly) && quiclyErr != nil {
					t.Skipf("quicly CLI unavailable (%v). Set QUICLY_BIN to enable", quiclyErr)
				}
				smokePair(t, client, server)
			})
		}
	}
}

// Each call to json.Encoder.Encode writes one complete record.
type sampleWriter chan []byte

func (w sampleWriter) Write(p []byte) (int, error) {
	select {
	case w <- bytes.Clone(p):
		return len(p), nil
	default:
		return 0, errors.New("too many server samples")
	}
}

func receiveSample(t *testing.T, ctx context.Context, samples sampleWriter, dest any) {
	t.Helper()
	select {
	case record, ok := <-samples:
		if !ok {
			t.Fatal("server exited before reporting a sample")
		}
		if err := json.Unmarshal(record, dest); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server sample")
	}
}

func smokePair(t *testing.T, client, server string) {
	t.Helper()
	const runs = 2
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	serverDone := make(chan error, 1)
	serverSamples := make(sampleWriter, 2*runs+2)
	go func() {
		serverDone <- run(ctx, []string{"server", "-impl", server, "-addr", "127.0.0.1:0"}, serverSamples)
		close(serverSamples)
	}()
	defer func() {
		cancel()
		if err := <-serverDone; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Error(err)
		}
	}()

	var ready readySample
	receiveSample(t, ctx, serverSamples, &ready)
	if ready.Type != "ready" || ready.Impl != server || ready.Addr == "" || (server == quicly && len(ready.Argv) == 0) {
		t.Fatalf("invalid ready sample: %+v", ready)
	}
	for _, workload := range []struct {
		mode string
		size uint64
	}{{"transfer", 1 << 20}, {"handshake", 1}} {
		var out bytes.Buffer
		args := []string{"client", "-impl", client, "-server", ready.Addr, "-size", fmt.Sprint(workload.size),
			"-n", fmt.Sprint(runs), "-mode", workload.mode}
		if err := run(ctx, args, &out); err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(&out)
		for i := 1; i <= runs; i++ {
			var sample clientSample
			if err := dec.Decode(&sample); err != nil {
				t.Fatal(err)
			}
			if sample.Type != "run" || sample.Impl != client || sample.Run != i || sample.Bytes != workload.size ||
				sample.WallNS <= 0 || sample.GoodputGbps <= 0 {
				t.Fatalf("invalid client sample: %+v", sample)
			}
			if client == quicly && workload.mode == "transfer" {
				if sample.HandshakeNS != nil {
					t.Fatalf("unexpected quicly transfer handshake: %+v", sample)
				}
			} else if sample.HandshakeNS == nil || *sample.HandshakeNS < 0 || *sample.HandshakeNS > sample.WallNS {
				t.Fatalf("invalid client handshake: %+v", sample)
			}
			if client == quicly {
				if len(sample.Argv) == 0 || sample.UserNS+sample.SysNS <= 0 {
					t.Fatalf("invalid quicly client metrics: %+v", sample)
				}
			} else {
				checkSocketSample(t, sample.connectionSample)
			}

			var served connectionSample
			receiveSample(t, ctx, serverSamples, &served)
			if served.Type != "connection" || served.Impl != server {
				t.Fatalf("invalid server sample: %+v", served)
			}
			if server != quicly {
				if served.Bytes != workload.size {
					t.Fatalf("server sent %d bytes, want %d", served.Bytes, workload.size)
				}
				checkSocketSample(t, served)
			}
		}
		var summary clientSummary
		if err := dec.Decode(&summary); err != nil {
			t.Fatal(err)
		}
		if summary.Type != "summary" || summary.Impl != client || summary.Runs != runs ||
			summary.Bytes != workload.size || summary.Goodput.Median <= 0 ||
			(workload.mode == "handshake" && (summary.Handshake == nil || summary.Handshake.ConnsSec <= 0)) {
			t.Fatalf("invalid summary: %+v", summary)
		}
		if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after the summary, got %v", err)
		}
	}
	if server == quicly {
		cancel()
		var summary quiclyServerSummary
		receiveSample(t, t.Context(), serverSamples, &summary)
		if summary.Type != "server_summary" || summary.Impl != server || summary.Connections != 2*runs ||
			summary.UserNS+summary.SysNS <= 0 {
			t.Fatalf("invalid quicly server summary: %+v", summary)
		}
	}
}

func checkSocketSample(t *testing.T, sample connectionSample) {
	t.Helper()
	if sample.UserNS < 0 || sample.SysNS < 0 || sample.SocketSample == nil || sample.IPv4MTUDiscover == nil ||
		*sample.IPv4MTUDiscover != unix.IP_PMTUDISC_PROBE ||
		sample.UDPPayloadCeiling < 1200 || sample.ReceiveBuffer <= 0 || sample.SendBuffer <= 0 {
		t.Fatalf("invalid socket or CPU sample: %+v", sample)
	}
	if sample.Impl == implQuack {
		if sample.PLPMTU < 1200 || sample.PLPMTU > sample.UDPPayloadCeiling {
			t.Fatalf("invalid quack PLPMTU: %+v", sample)
		}
		if sample.Sender == nil || sample.Sender.PeakCwnd <= 0 || sample.Sender.PeakBytesInFlight <= 0 {
			t.Fatalf("missing quack sender stats: %+v", sample.Sender)
		}
		if sample.Type == "connection" && sample.Bytes >= 1<<20 && sample.GSO && sample.Sender.GSOBatches == 0 {
			t.Fatal("missing server GSO batches")
		}
	}
}

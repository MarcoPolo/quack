//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("uses real loopback UDP sockets")
	}
	for _, server := range []string{mQuic, quicGo} {
		for _, client := range []string{mQuic, quicGo} {
			t.Run(client+"_to_"+server, func(t *testing.T) {
				smokePair(t, client, server)
			})
		}
	}
}

func smokePair(t *testing.T, client, server string) {
	t.Helper()
	const size, runs = 1 << 20, 2
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tlsConfig, err := serverTLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	sock, err := listenUDP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	serverDone := make(chan error, 1)
	serverSamples := make(chan connectionSample, runs)
	go func() {
		serverDone <- serve(ctx, server, sock, tlsConfig, func(sample any) error {
			select {
			case serverSamples <- sample.(connectionSample):
				return nil
			default:
				return errors.New("too many server samples")
			}
		})
	}()
	defer func() {
		cancel()
		if err := <-serverDone; !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Error(err)
		}
	}()

	var out bytes.Buffer
	addr := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	args := []string{"client", "-impl", client, "-server", addr.String(), "-size", fmt.Sprint(size), "-n", fmt.Sprint(runs)}
	if err := run(ctx, args, &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i := 1; i <= runs; i++ {
		var sample clientSample
		if err := dec.Decode(&sample); err != nil {
			t.Fatal(err)
		}
		if sample.Type != "run" || sample.Impl != client || sample.Run != i || sample.Bytes != size ||
			sample.WallNS < sample.HandshakeNS || sample.HandshakeNS <= 0 || sample.GoodputGbps <= 0 {
			t.Fatalf("invalid client sample: %+v", sample)
		}
		checkSocketSample(t, sample.connectionSample)

		select {
		case sample := <-serverSamples:
			if sample.Type != "connection" || sample.Impl != server || sample.Bytes != size {
				t.Fatalf("invalid server sample: %+v", sample)
			}
			checkSocketSample(t, sample)
		case <-ctx.Done():
			t.Fatal("timed out waiting for server sample")
		}
	}
	var summary clientSummary
	if err := dec.Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.Type != "summary" || summary.Impl != client || summary.Runs != runs || summary.Bytes != size ||
		summary.Goodput.Median <= 0 {
		t.Fatalf("invalid summary: %+v", summary)
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after the summary, got %v", err)
	}
}

func checkSocketSample(t *testing.T, sample connectionSample) {
	t.Helper()
	if sample.UserNS < 0 || sample.SysNS < 0 || sample.IPv4MTUDiscover == nil ||
		*sample.IPv4MTUDiscover != unix.IP_PMTUDISC_PROBE ||
		sample.UDPPayloadCeiling < 1200 || sample.ReceiveBuffer <= 0 || sample.SendBuffer <= 0 {
		t.Fatalf("invalid socket or CPU sample: %+v", sample)
	}
	if sample.Impl == mQuic {
		if sample.PLPMTU < 1200 || sample.PLPMTU > sample.UDPPayloadCeiling {
			t.Fatalf("invalid m-quic PLPMTU: %+v", sample)
		}
		if sample.Sender == nil || sample.Sender.PeakCwnd <= 0 || sample.Sender.PeakBytesInFlight <= 0 {
			t.Fatalf("missing m-quic sender stats: %+v", sample.Sender)
		}
		if sample.Type == "connection" && sample.GSO && sample.Sender.GSOBatches == 0 {
			t.Fatal("missing server GSO batches")
		}
	}
}

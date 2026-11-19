//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"origin.cursor.com/marcopolo/m-quic/hq"
)

func quiclyBinary() string {
	if path := os.Getenv("QUICLY_BIN"); path != "" {
		return path
	}
	return "quicly-cli"
}

func quiclyArgs() []string {
	return []string{"-G", "-b", "7340032", "-a", hq.ALPN}
}

// The CLI writes status and errors to stderr, independent of -O.
type quiclyLog struct {
	pending []byte
	line    func(string)
}

func (l *quiclyLog) Write(p []byte) (int, error) {
	l.pending = append(l.pending, p...)
	for {
		line, rest, found := bytes.Cut(l.pending, []byte("\n"))
		if !found {
			break
		}
		l.line(string(line))
		l.pending = rest
	}
	return len(p), nil
}

func quiclyCommand(ctx context.Context, bin string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

func fetchQuicly(ctx context.Context, bin string, peer netip.AddrPort, size int64, mode string) (clientSample, error) {
	if !peer.Addr().Is4() {
		return clientSample{}, errors.New("quicly CLI requires an IPv4 peer")
	}
	args := quiclyArgs()
	var trace *os.File
	if mode == "handshake" {
		var err error
		trace, err = os.CreateTemp("", "quicbenchnet-trace.*")
		if err != nil {
			return clientSample{}, err
		}
		defer trace.Close()
		// The CLI opens the inherited descriptor path. Unlink the trace now
		// so it is also discarded if the benchmark is forcibly stopped.
		if err := os.Remove(trace.Name()); err != nil {
			return clientSample{}, err
		}
		args = append(args, "-e", "/dev/fd/3")
	}
	args = append(args, "-O", "-p", "/"+strconv.FormatInt(size, 10),
		peer.Addr().String(), strconv.Itoa(int(peer.Port())))
	cmd := quiclyCommand(ctx, bin, args)
	if trace != nil {
		cmd.ExtraFiles = []*os.File{trace}
	}
	var completed time.Time
	var failure string
	cmd.Stderr = &quiclyLog{line: func(line string) {
		switch {
		case strings.HasPrefix(line, "packets-received:"):
			completed = time.Now()
		case strings.HasPrefix(line, "received RESET_STREAM:"),
			strings.HasPrefix(line, "TLS alert:"),
			strings.HasPrefix(line, "transport close:"),
			strings.HasPrefix(line, "application close:"),
			line == "stateless reset", line == "no compatible version",
			strings.HasPrefix(line, "unexpected close:"):
			failure = line
		default:
			fmt.Fprintln(os.Stderr, line)
		}
	}}
	start := time.Now()
	err := cmd.Run()
	if ctx.Err() != nil {
		return clientSample{}, ctx.Err()
	}
	if failure != "" {
		return clientSample{}, fmt.Errorf("quicly client: %s", failure)
	}
	if err != nil {
		return clientSample{}, fmt.Errorf("quicly client: %w", err)
	}
	if completed.IsZero() {
		return clientSample{}, errors.New("quicly client exited without completing the request")
	}
	wall := completed.Sub(start).Nanoseconds()
	sample := clientSample{
		connectionSample: connectionSample{
			Type: "run", Impl: quicly, Bytes: uint64(size),
			cpuTime: childCPU(cmd.ProcessState.SysUsage().(*syscall.Rusage)),
		},
		WallNS: wall, GoodputGbps: float64(size) * 8 / float64(wall), Argv: cmd.Args,
	}
	if trace != nil {
		handshake, err := quiclyHandshake(trace)
		if err != nil {
			return clientSample{}, err
		}
		sample.HandshakeNS = &handshake
	}
	return sample, nil
}

func quiclyHandshake(trace *os.File) (int64, error) {
	// Opening /dev/fd/3 gives the CLI a separate file offset.
	lines := bufio.NewScanner(trace)
	for lines.Scan() {
		var event struct {
			Module string  `json:"module"`
			Type   string  `json:"type"`
			Msec   *uint64 `json:"handshake-confirmed-msec"`
		}
		if err := json.Unmarshal(lines.Bytes(), &event); err != nil {
			return 0, fmt.Errorf("quicly event log: %w", err)
		}
		if event.Module == quicly && event.Type == "conn_stats" && event.Msec != nil && *event.Msec < uint64(timeout/time.Millisecond) {
			return (time.Duration(*event.Msec) * time.Millisecond).Nanoseconds(), nil
		}
	}
	if err := lines.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("quicly event log has no confirmed handshake time")
}

type quiclyServerSummary struct {
	Type        string `json:"type"`
	Impl        string `json:"impl"`
	Connections int    `json:"connections"`
	cpuTime
}

type quiclyConnection struct {
	Type string `json:"type"`
	Impl string `json:"impl"`
}

func serveQuicly(ctx context.Context, bin string, addr netip.AddrPort, cert, key string, report func(any) error) error {
	if !addr.Addr().Is4() {
		return errors.New("quicly CLI requires an IPv4 listen address")
	}
	if (cert == "") != (key == "") {
		return errors.New("-cert and -key must be supplied together")
	}
	if cert == "" {
		dir, err := os.MkdirTemp("", "quicbenchnet-tls.*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		if err := writeQuiclyTLS(cert, key); err != nil {
			return err
		}
	}

	// Let the CLI bind an inherited socket. getsockname on our descriptor
	// detects readiness and discovers the port if the caller requested :0.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return err
	}
	sock := os.NewFile(uintptr(fd), "quicly UDP socket")
	defer sock.Close()
	args := append(quiclyArgs(), "-c", cert, "-k", key, "--sockfd", "3",
		addr.Addr().String(), strconv.Itoa(int(addr.Port())))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Give startup and reporting failures the same child cleanup as shutdown.
	cmd := quiclyCommand(ctx, bin, args)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 2 * time.Second
	cmd.ExtraFiles = []*os.File{sock}
	closes := make(chan struct{})
	cmd.Stderr = &quiclyLog{line: func(line string) {
		switch {
		case strings.HasPrefix(line, "application close:code=0x0;"),
			strings.HasPrefix(line, "transport close:code=0x0;"):
			select {
			case closes <- struct{}{}:
			case <-ctx.Done():
			}
		default:
			fmt.Fprintln(os.Stderr, line)
		}
	}}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("quicly server: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil {
				err = errors.New("exited before listening")
			}
			return fmt.Errorf("quicly server: %w", err)
		case <-tick.C:
			bound, err := unix.Getsockname(fd)
			if err != nil {
				cancel()
				<-done
				return err
			}
			port := bound.(*unix.SockaddrInet4).Port
			if port == 0 {
				continue
			}
			listen := netip.AddrPortFrom(addr.Addr(), uint16(port))
			if err := report(readySample{Type: "ready", Impl: quicly, Addr: listen.String(), Argv: cmd.Args}); err != nil {
				cancel()
				<-done
				return err
			}
		}
		break
	}
	tick.Stop()
	summary := quiclyServerSummary{Type: "server_summary", Impl: quicly}
	for {
		select {
		case <-closes:
			summary.Connections++
			if err := report(quiclyConnection{Type: "connection", Impl: quicly}); err != nil {
				cancel()
				<-done
				return err
			}
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("quicly server: %w", err)
			}
			if ctx.Err() == nil {
				return errors.New("quicly server exited unexpectedly")
			}
			summary.cpuTime = childCPU(cmd.ProcessState.SysUsage().(*syscall.Rusage))
			return report(summary)
		}
	}
}

func writeQuiclyTLS(cert, key string) error {
	cfg, err := serverTLS("", "")
	if err != nil {
		return err
	}
	pair := cfg.Certificates[0]
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		return err
	}
	return os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600)
}

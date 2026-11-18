package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/gob"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing/fstest"
	"time"

	"origin.cursor.com/marcopolo/m-quic/internal/perfcount"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/udp"
)

const callgrindBase = 0x43540000

type meter struct {
	mode  string
	start time.Time
}

func (m *meter) begin() {
	switch m.mode {
	case "callgrind":
		callgrindRequest(callgrindBase + 4)
	case "perf":
		perfSignal("begin")
	case "time":
		m.start = time.Now()
	}
}
func (m *meter) end() {
	switch m.mode {
	case "callgrind":
		callgrindRequest(callgrindBase)
		callgrindRequest(callgrindBase + 5)
	case "perf":
		perfSignal("end")
	case "time":
		fmt.Println(time.Since(m.start).Nanoseconds())
	}
}
func (*meter) Begin(udp.Call) {}
func (*meter) End(udp.Call)   {}
func (m *meter) Established() {
	m.end()
	m.begin()
}

func perfSignal(signal string) {
	fmt.Println(signal)
	var ack [1]byte
	if _, err := os.Stdin.Read(ack[:]); err != nil {
		log.Fatal(err)
	}
}

func listen() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func benchmarkTLS() (client, server *tls.Config, err error) {
	client, server, err = testutil.TLS()
	if err == nil {
		// The default hybrid exchange uses the process-global crypto RNG.
		client.CurvePreferences = []tls.CurveID{tls.X25519}
		server.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	return
}

func worker(mode, path, side, peer string) error {
	clientTLS, serverTLS, err := benchmarkTLS()
	if err != nil {
		return err
	}
	payload := testutil.Payload()
	measure := &meter{mode: mode}
	server := side == "server"
	if path != "" {
		cfg := clientTLS
		if server {
			cfg = serverTLS
		}
		return replay(path, cfg, server, payload, measure)
	}
	fd := os.NewFile(3, "benchmark UDP socket")
	conn, err := net.FilePacketConn(fd)
	fd.Close()
	if err != nil {
		return err
	}
	sock := conn.(*net.UDPConn)
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var dst bytes.Buffer
	dst.Grow(len(payload))
	files := fstest.MapFS{"file": &fstest.MapFile{Data: payload}}
	measure.begin()
	if server {
		err = udp.ServeOne(ctx, sock, serverTLS, files, measure)
	} else {
		err = udp.Fetch(ctx, sock, netip.MustParseAddrPort(peer), clientTLS, "/file", &dst, measure)
	}
	measure.end()
	if err == nil && !server && !bytes.Equal(payload, dst.Bytes()) {
		err = errors.New("socket response differs from fixture")
	}
	return err
}

func profileTotal(path string) (uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		if value, ok := strings.CutPrefix(scan.Text(), "totals: "); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil || n == 0 {
				return 0, fmt.Errorf("invalid Ir total in %s: %q", path, value)
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("missing Ir total in %s: %v", path, scan.Err())
}

func runWorker(mode, prefix, path, side, peer string, fd *os.File) ([2]uint64, error) {
	var counts [2]uint64
	binary, err := os.Executable()
	if err != nil {
		return counts, err
	}
	args := []string{binary, "-worker", side, "-counter", mode, "-trace", path, "-peer", peer}
	if mode == "perf" {
		return perfWorker(args, fd)
	}
	if mode == "callgrind" {
		args = append([]string{"valgrind", "--quiet", "--tool=callgrind", "--instr-atstart=no", "--callgrind-out-file=" + prefix}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	if fd != nil {
		cmd.ExtraFiles = []*os.File{fd}
	}
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		return counts, err
	}
	if mode == "callgrind" {
		for phase := range counts {
			counts[phase], err = profileTotal(fmt.Sprintf("%s.%d", prefix, phase+1))
			if err != nil {
				return counts, err
			}
		}
		return counts, nil
	}
	_, err = fmt.Sscan(string(output), &counts[0], &counts[1])
	return counts, err
}

type sample [2][2]uint64 // side, phase

func loopback(mode, prefix string) (sample, error) {
	var result sample
	server, err := listen()
	if err != nil {
		return result, err
	}
	defer server.Close()
	client, err := listen()
	if err != nil {
		return result, err
	}
	defer client.Close()
	sf, err := server.File()
	if err != nil {
		return result, err
	}
	defer sf.Close()
	cf, err := client.File()
	if err != nil {
		return result, err
	}
	defer cf.Close()
	ch := make(chan error, 1)
	go func() {
		var err error
		result[1], err = runWorker(mode, prefix+"-server", "", "server", "", sf)
		ch <- err
	}()
	result[0], err = runWorker(mode, prefix+"-client", "", "client", server.LocalAddr().String(), cf)
	err = errors.Join(err, <-ch)
	return result, err
}

func report(path, unit string, samples []sample) {
	for phase, scenario := range []string{"handshake", "download"} {
		for side, role := range []string{"client", "server", "total"} {
			if phase == 0 && side == 2 {
				break
			}
			values := make([]uint64, len(samples))
			for i, s := range samples {
				if side == 2 {
					values[i] = s[0][phase] + s[1][phase]
				} else {
					values[i] = s[side][phase]
				}
			}
			slices.Sort(values)
			mid := len(values) / 2
			median := values[mid]
			if len(values)%2 == 0 {
				median = values[mid-1] + (median-values[mid-1])/2
			}
			perByte := "-"
			if phase == 1 && unit != "ns" {
				perByte = fmt.Sprintf("%.3f", float64(median)/testutil.Size)
			}
			fmt.Printf("%s\t%s\t%s\t%d\t%d\t%s\n", path, scenario, role, median, values[0], perByte)
		}
	}
}

func availablePerf() error {
	c, err := perfcount.Open()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Begin(); err != nil {
		return err
	}
	_, err = c.End()
	return err
}

func main() {
	n := flag.Int("n", 15, "iterations per measurement path")
	mode := flag.String("counter", "auto", "auto, perf, callgrind, or time")
	profiles := flag.String("profiles", "", "keep Callgrind profiles in this directory")
	role := flag.String("worker", "", "internal: isolated worker role")
	trace := flag.String("trace", "", "internal: memory transcript")
	peer := flag.String("peer", "", "internal: loopback server address")
	flag.Parse()
	if err := os.Setenv("GODEBUG", os.Getenv("GODEBUG")+",cryptocustomrand=1,asyncpreemptoff=1"); err != nil {
		log.Fatal(err)
	}
	if *role != "" {
		runtime.GOMAXPROCS(1)
		debug.SetGCPercent(-1)
		if err := worker(*mode, *trace, *role, *peer); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *n < 1 {
		log.Fatal("n must be positive")
	}
	if *mode == "auto" {
		if err := availablePerf(); err == nil {
			*mode = "perf"
		} else {
			fmt.Printf("perf unavailable: %v\n", err)
			if _, err := exec.LookPath("valgrind"); err == nil && callgrindSupported {
				*mode = "callgrind"
			} else {
				*mode = "time"
			}
		}
	}
	switch *mode {
	case "perf":
		if err := availablePerf(); err != nil {
			log.Fatal(err)
		}
	case "callgrind":
		if !callgrindSupported {
			log.Fatal("Callgrind client requests require amd64")
		}
	case "time":
	default:
		log.Fatalf("unknown counter %q", *mode)
	}
	if err := benchmark(*n, *mode, *profiles); err != nil {
		log.Fatal(err)
	}
}

func benchmark(n int, mode, profiles string) error {
	temp, err := os.MkdirTemp("", "quicbench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	if profiles == "" {
		profiles = temp
	}
	if err := os.MkdirAll(profiles, 0755); err != nil {
		return err
	}
	client, server, err := benchmarkTLS()
	if err != nil {
		return err
	}
	traces, err := record(client, server, testutil.Payload())
	if err != nil {
		return err
	}
	names := [2]string{"client", "server"}
	var paths [2]string
	for i, name := range names {
		paths[i] = filepath.Join(temp, name+".gob")
		file, err := os.Create(paths[i])
		if err != nil {
			return err
		}
		err = errors.Join(gob.NewEncoder(file).Encode(traces[i]), file.Close())
		if err != nil {
			return err
		}
	}
	memory, socket := make([]sample, n), make([]sample, n)
	for i := range n {
		for side, name := range names {
			prefix := filepath.Join(profiles, fmt.Sprintf("memory-%d-%s", i+1, name))
			memory[i][side], err = runWorker(mode, prefix, paths[side], name, "", nil)
			if err != nil {
				return fmt.Errorf("memory %s iteration %d: %w", name, i+1, err)
			}
		}
		socket[i], err = loopback(mode, filepath.Join(profiles, fmt.Sprintf("loopback-%d", i+1)))
		if err != nil {
			return fmt.Errorf("loopback iteration %d: %w", i+1, err)
		}
	}
	unit := "instructions"
	if mode == "time" {
		unit = "ns"
	}
	fmt.Printf("counter=%s iterations=%d unit=%s download_bytes=%d\n", mode, n, unit, testutil.Size)
	fmt.Println("path\tscenario\tside\tmedian\tmin\tmedian_instructions_per_byte")
	report("memory", unit, memory)
	report("loopback", unit, socket)
	return nil
}

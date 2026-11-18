package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"runtime"
	"slices"
	"testing/fstest"
	"time"

	"github.com/marco/quic/internal/perfcount"
	"github.com/marco/quic/internal/sim"
	"github.com/marco/quic/internal/testutil"
	"github.com/marco/quic/udp"
)

type sample struct{ instructions, ns uint64 }

type recorder struct {
	counter *perfcount.Counter
	err     error
	when    time.Time
	phase   int
	values  [2]sample
}

func newRecorder() *recorder {
	c, err := perfcount.Open()
	return &recorder{counter: c, err: err}
}
func (r *recorder) Begin() {
	r.when = time.Now()
	if r.err == nil {
		r.err = r.counter.Begin()
	}
}
func (r *recorder) End() {
	var count uint64
	if r.err == nil {
		count, r.err = r.counter.End()
	}
	s := &r.values[r.phase]
	s.instructions += count
	s.ns += uint64(time.Since(r.when))
}
func (r *recorder) close() {
	if r.counter != nil {
		r.counter.Close()
	}
}

type socketRecorder struct {
	r    *recorder
	full bool
}

func (s socketRecorder) Begin(udp.Call) {
	if !s.full {
		s.r.Begin()
	}
}
func (s socketRecorder) End(udp.Call) {
	if !s.full {
		s.r.End()
	}
}
func (s socketRecorder) Established() {
	if s.full {
		s.r.End()
	}
	s.r.phase = 1
	if s.full {
		s.r.Begin()
	}
}

type runResult struct {
	sides    [2][2]sample // client/server, handshake/download
	pmuError error
}

func memory(clientTLS, serverTLS *tls.Config, payload []byte) (runResult, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	client, server := newRecorder(), newRecorder()
	defer client.close()
	defer server.close()
	var result runResult
	p, err := sim.New(clientTLS, serverTLS, [2]sim.Observer{client, server})
	if err != nil {
		return result, err
	}
	defer p.Close()
	if err = p.Handshake(); err != nil {
		return result, err
	}
	client.phase, server.phase = 1, 1
	if err = p.Download(payload, make([]byte, len(payload))); err != nil {
		return result, err
	}
	result.sides = [2][2]sample{client.values, server.values}
	result.pmuError = errors.Join(client.err, server.err)
	return result, nil
}

type sideResult struct {
	values        [2]sample
	pmuError, err error
}

func socketSide(full bool, run func(udp.Observer) error) sideResult {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r := newRecorder()
	defer r.close()
	if full {
		r.Begin()
	}
	err := run(socketRecorder{r: r, full: full})
	if full {
		r.End()
	}
	if err == nil && r.phase != 1 {
		err = errors.New("socket measurement never reached the established phase")
	}
	return sideResult{values: r.values, pmuError: r.err, err: err}
}
func listen() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}
func socket(clientTLS, serverTLS *tls.Config, payload []byte, full bool) (runResult, error) {
	var result runResult
	sock, err := listen()
	if err != nil {
		return result, err
	}
	defer sock.Close()
	clientSock, err := listen()
	if err != nil {
		return result, err
	}
	defer clientSock.Close()
	peer := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverResult := make(chan sideResult, 1)
	files := fstest.MapFS{"file": &fstest.MapFile{Data: payload}}
	go func() {
		serverResult <- socketSide(full, func(obs udp.Observer) error {
			return udp.ServeOne(ctx, sock, serverTLS, files, obs)
		})
	}()
	var dst bytes.Buffer
	dst.Grow(len(payload))
	client := socketSide(full, func(obs udp.Observer) error {
		return udp.Fetch(ctx, clientSock, peer, clientTLS, "/file", &dst, obs)
	})
	if client.err != nil {
		cancel()
	}
	server := <-serverResult
	if err := errors.Join(client.err, server.err); err != nil {
		return result, err
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		return result, errors.New("loopback response differs from fixture")
	}
	result.sides = [2][2]sample{client.values, server.values}
	result.pmuError = errors.Join(client.pmuError, server.pmuError)
	return result, nil
}

func printStats(label string, values []uint64, unit string) {
	slices.Sort(values)
	mid := len(values) / 2
	median := values[mid]
	if len(values)%2 == 0 {
		median = values[mid-1] + (median-values[mid-1])/2
	}
	fmt.Printf("  %-17s median=%d min=%d %s\n", label, median, values[0], unit)
}
func report(path string, results []runResult, usePerf bool) {
	unit := "instructions/op"
	if !usePerf {
		unit = "ns/op"
	}
	fmt.Println(path)
	for phase, name := range []string{"handshake", "download 1 MiB"} {
		fmt.Printf(" %s\n", name)
		sampleValue := func(s sample) uint64 {
			if usePerf {
				return s.instructions
			}
			return s.ns
		}
		client, server, total := make([]uint64, len(results)), make([]uint64, len(results)), make([]uint64, len(results))
		for i, r := range results {
			client[i] = sampleValue(r.sides[0][phase])
			server[i] = sampleValue(r.sides[1][phase])
			total[i] = client[i] + server[i]
		}
		printStats("client", client, unit)
		printStats("server", server, unit)
		if phase == 1 {
			printStats("total", total, unit)
		}
	}
}
func firstError(err error) error {
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		return firstError(group.Unwrap()[0])
	}
	return err
}

func main() {
	n := flag.Int("n", 15, "iterations per measurement path")
	flag.Parse()
	if *n < 1 {
		log.Fatal("n must be positive")
	}
	client, server, err := testutil.TLS()
	if err != nil {
		log.Fatal(err)
	}
	payload := testutil.Payload()
	names := [3]string{"memory / core calls", "loopback / core calls", "loopback / full socket path"}
	runs := [3][]runResult{}
	var pmuError error
	for i := 0; i < *n; i++ {
		for path := range names {
			var result runResult
			if path == 0 {
				result, err = memory(client, server, payload)
			} else {
				result, err = socket(client, server, payload, path == 2)
			}
			if err != nil {
				log.Fatalf("%s iteration %d: %v", names[path], i+1, err)
			}
			if pmuError == nil {
				pmuError = result.pmuError
			}
			runs[path] = append(runs[path], result)
		}
	}
	if pmuError != nil {
		fmt.Printf("Instruction counting unavailable: %v. Reporting ns/op instead.\n", firstError(pmuError))
	}
	fmt.Printf("Iterations per path: %d\n", *n)
	for i, name := range names {
		report(name, runs[i], pmuError == nil)
	}
}

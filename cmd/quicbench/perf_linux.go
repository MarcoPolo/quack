package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"

	"origin.cursor.com/marcopolo/m-quic/internal/perfcount"
	"golang.org/x/sys/unix"
)

func perfWorker(args []string, fd *os.File) ([2]uint64, error) {
	var counts [2]uint64
	// Stop the single-threaded launcher before exec so every Go runtime
	// thread inherits the event, including the TLS handshake's thread.
	cmd := exec.Command("/bin/sh", append([]string{"-c", `kill -STOP $$; exec "$@"`, "quicbench"}, args...)...)
	cmd.Stderr = os.Stderr
	if fd != nil {
		cmd.ExtraFiles = []*os.File{fd}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return counts, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return counts, err
	}
	if err := cmd.Start(); err != nil {
		return counts, err
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()
	var status unix.WaitStatus
	if _, err = unix.Wait4(cmd.Process.Pid, &status, unix.WUNTRACED, nil); err != nil {
		return counts, err
	}
	if !status.Stopped() {
		return counts, fmt.Errorf("perf worker did not stop before exec: %v", status)
	}
	c, err := perfcount.OpenProcess(cmd.Process.Pid)
	if err != nil {
		return counts, err
	}
	defer c.Close()
	if err := cmd.Process.Signal(unix.SIGCONT); err != nil {
		return counts, err
	}
	scan := bufio.NewScanner(stdout)
	for phase := range counts {
		for _, signal := range []string{"begin", "end"} {
			if !scan.Scan() || scan.Text() != signal {
				return counts, fmt.Errorf("perf worker did not send %q: %v", signal, scan.Err())
			}
			if signal == "begin" {
				err = c.Begin()
			} else {
				counts[phase], err = c.End()
			}
			if err != nil {
				return counts, err
			}
			if _, err := stdin.Write([]byte{1}); err != nil {
				return counts, err
			}
		}
	}
	return counts, cmd.Wait()
}

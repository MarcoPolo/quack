//go:build unix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockTicketKeys(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX)
}

//go:build !linux

package main

import (
	"errors"
	"os"
)

func perfWorker([]string, *os.File) ([2]uint64, error) {
	return [2]uint64{}, errors.New("perf requires Linux")
}

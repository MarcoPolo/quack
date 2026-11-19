//go:build linux

package main

import (
	"errors"
	"io"
	"io/fs"
	"strconv"
)

const (
	maxSize    = 1<<62 - 1 // QUIC's maximum stream offset
	requestMax = len("GET /4611686018427387903\r\n")
)

func parseSize(name string) (int64, error) {
	size, err := strconv.ParseInt(name, 10, 63)
	if err != nil || size < 0 || strconv.FormatInt(size, 10) != name {
		return 0, fs.ErrInvalid
	}
	return size, nil
}

type syntheticFS struct{}

func (syntheticFS) Open(name string) (fs.File, error) {
	size, err := parseSize(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &syntheticFile{remaining: size}, nil
}

type syntheticFile struct {
	remaining int64
}

func (f *syntheticFile) Read(p []byte) (int, error) {
	n := int(min(int64(len(p)), f.remaining))
	clear(p[:n])
	f.remaining -= int64(n)
	if f.remaining == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (*syntheticFile) Close() error               { return nil }
func (*syntheticFile) Stat() (fs.FileInfo, error) { return nil, errors.ErrUnsupported }

// quic-go can write directly from the immutable payload instead of filling a
// scratch buffer, as the HQ filesystem path does.
var zeros [32 << 10]byte

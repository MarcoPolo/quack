package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

func (opt options) loadResetKey() ([32]byte, error) {
	path := opt.resetKey
	if path == "" {
		if opt.ticketKeys == "" {
			return [32]byte{}, nil
		}
		path = opt.ticketKeys + ".reset"
	}
	key, err := loadResetKey(path)
	if err != nil {
		return key, fmt.Errorf("reset key %q: %w", path, err)
	}
	return key, nil
}

func loadResetKey(path string) ([32]byte, error) {
	var key [32]byte
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return key, err
	}
	defer lock.Close()
	if err := lockKeyFile(lock); err != nil {
		return key, err
	}

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := rand.Read(key[:]); err != nil {
			return key, err
		}
		return key, writeKeyFile(path, key[:])
	}
	if err != nil {
		return key, err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(key)) ||
		runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		return key, errors.New("expected a regular 0600 file containing 32 bytes")
	}
	file, err := os.Open(path)
	if err != nil {
		return key, err
	}
	defer file.Close()
	if _, err := io.ReadFull(file, key[:]); err != nil {
		return key, err
	}
	if key == ([32]byte{}) {
		return key, errors.New("reset key is all zero")
	}
	return key, nil
}

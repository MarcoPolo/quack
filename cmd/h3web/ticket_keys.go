package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	ticketKeyMagic    = "H3TK\x01"
	ticketKeyDataSize = len(ticketKeyMagic) + 8 + 2*32
	ticketKeyFileSize = ticketKeyDataSize + sha256.Size
	ticketKeyRotation = 24 * time.Hour
)

func loadTicketKeys(path string, now time.Time) ([][32]byte, error) {
	// Serialize rotations across overlapping instances. The lock's inode
	// stays in place while the key file is replaced atomically.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := lockTicketKeys(lock); err != nil {
		return nil, err
	}

	var current, previous [32]byte
	rotated, err := readTicketKeys(path, &current, &previous)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	case now.Sub(rotated) < ticketKeyRotation:
		return [][32]byte{current, previous}, nil
	}

	previous = current
	if previous == ([32]byte{}) {
		if _, err := rand.Read(previous[:]); err != nil {
			return nil, err
		}
	}
	if _, err := rand.Read(current[:]); err != nil {
		return nil, err
	}
	data := binary.BigEndian.AppendUint64([]byte(ticketKeyMagic), uint64(now.Unix()))
	data = append(data, current[:]...)
	data = append(data, previous[:]...)
	checksum := sha256.Sum256(data)
	data = append(data, checksum[:]...)
	if err := writeTicketKeys(path, data); err != nil {
		return nil, err
	}
	return [][32]byte{current, previous}, nil
}

func readTicketKeys(path string, current, previous *[32]byte) (time.Time, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(ticketKeyFileSize) ||
		(runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		return time.Time{}, errors.New("expected a regular 0600 ticket key file with the documented size")
	}
	file, err := os.Open(path)
	if err != nil {
		return time.Time{}, err
	}
	defer file.Close()
	var data [ticketKeyFileSize]byte
	if _, err := io.ReadFull(file, data[:]); err != nil {
		return time.Time{}, err
	}
	if string(data[:len(ticketKeyMagic)]) != ticketKeyMagic {
		return time.Time{}, errors.New("unrecognized ticket key file format")
	}
	checksum := sha256.Sum256(data[:ticketKeyDataSize])
	if !bytes.Equal(data[ticketKeyDataSize:], checksum[:]) {
		return time.Time{}, errors.New("ticket key file checksum mismatch")
	}
	keys := data[len(ticketKeyMagic)+8 : ticketKeyDataSize]
	copy(current[:], keys[:32])
	copy(previous[:], keys[32:])
	seconds := int64(binary.BigEndian.Uint64(data[len(ticketKeyMagic):]))
	if seconds <= 0 || *current == ([32]byte{}) || *previous == ([32]byte{}) || *previous == *current {
		return time.Time{}, errors.New("invalid ticket key file")
	}
	return time.Unix(seconds, 0), nil
}

func writeTicketKeys(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".h3web-ticket-keys-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func configureTicketKeys(cfg *tls.Config, path string) (*tls.Config, error) {
	// QUIC clones the TLS configuration for each connection. Method values
	// give every clone access to the same key set, including after rotation.
	keys := new(tls.Config)
	if path != "" {
		loaded, err := loadTicketKeys(path, time.Now())
		if err != nil {
			return nil, fmt.Errorf("ticket keys %q: %w", path, err)
		}
		keys.SetSessionTicketKeys(loaded)
	}
	cfg.WrapSession = keys.EncryptTicket
	cfg.UnwrapSession = keys.DecryptTicket
	return keys, nil
}

func refreshTicketKeys(ctx context.Context, keys *tls.Config, path string) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			loaded, err := loadTicketKeys(path, now)
			if err != nil {
				log.Printf("ticket keys %q: %v", path, err)
				continue
			}
			keys.SetSessionTicketKeys(loaded)
		}
	}
}

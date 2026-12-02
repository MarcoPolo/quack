package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResetKeyPersistence(t *testing.T) {
	if key, err := (options{}).loadResetKey(); err != nil || key != ([32]byte{}) {
		t.Fatalf("ephemeral configuration returned %x, %v", key, err)
	}
	opt := options{ticketKeys: filepath.Join(t.TempDir(), "tickets")}
	keys := make(chan [32]byte, 2)
	for range 2 {
		go func() {
			key, err := opt.loadResetKey()
			if err != nil {
				t.Error(err)
			}
			keys <- key
		}()
	}
	first, second := <-keys, <-keys
	if first == ([32]byte{}) || first != second {
		t.Fatal("concurrent starts did not load the same nonzero key")
	}
	path := opt.ticketKeys + ".reset"
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 32 || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("reset file size=%d mode=%v", info.Size(), info.Mode())
	}
	opt.resetKey = filepath.Join(filepath.Dir(path), "explicit")
	if key, err := opt.loadResetKey(); err != nil || key == first || key == ([32]byte{}) {
		t.Fatalf("explicit path returned unexpected key, %v", err)
	}
	for _, data := range [][]byte{{1}, make([]byte, 32), make([]byte, 33)} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadResetKey(path); err == nil {
			t.Fatalf("accepted invalid key of %d bytes", len(data))
		}
	}
}

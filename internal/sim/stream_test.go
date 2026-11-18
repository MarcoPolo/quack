package sim

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
)

func TestSparseFileTransfer(t *testing.T) {
	size := int64(50 << 20)
	if os.Getenv("MQUIC_LARGE_TRANSFER") == "1" {
		size = 1 << 30
	}
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Truncate(size); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{0, (1 << 20) - 6, size / 2, size - 13} {
		if _, err := file.WriteAt([]byte("ring boundary"), offset); err != nil {
			t.Fatal(err)
		}
	}
	want := sha256.New()
	if _, err := io.Copy(want, file); err != nil {
		t.Fatal(err)
	}
	client, server, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(client, server, [2]Observer{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Handshake(); err != nil {
		t.Fatal(err)
	}
	id, err := hq.Request(p.Client, "/file")
	if err != nil {
		t.Fatal(err)
	}
	responder := hq.Responder{Files: os.DirFS(dir)}
	defer responder.Close()
	got := sha256.New()
	var buf [32 << 10]byte
	var total int64
	finished := false
	for !finished {
		if err := p.step(); err != nil {
			t.Fatalf("after %d bytes: %v", total, err)
		}
		if err := responder.Step(p.Server); err != nil {
			t.Fatal(err)
		}
		for {
			n, fin := p.Client.Read(id, buf[:])
			got.Write(buf[:n])
			total += int64(n)
			if total > size {
				t.Fatalf("received more than %d bytes", size)
			}
			finished = fin
			if fin || n == 0 {
				break
			}
		}
	}
	if total != size || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatalf("wrong response, received %d of %d bytes", total, size)
	}
	t.Logf("verified %d bytes, SHA-256 %x", total, got.Sum(nil))
}

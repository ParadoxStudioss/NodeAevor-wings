package stage08vault

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestCompletedCaptureIsolation(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	outside := t.TempDir()
	key := filepath.Join(outside, "key")
	os.WriteFile(key, bytes.Repeat([]byte{7}, 32), 0600)
	source := filepath.Join(outside, "backup.tar.gz")
	data := []byte("completed stock archive")
	os.WriteFile(source, data, 0600)
	sha := sha1.Sum(data)
	legacy := hex.EncodeToString(sha[:])
	ctx := context.Background()
	a := "11111111-1111-1111-1111-111111111111"
	b := "22222222-2222-2222-2222-222222222222"
	id := "33333333-3333-3333-3333-333333333333"
	capture := func(server, hash string) (CaptureResult, error) {
		return CaptureCompletedLocal(ctx, root, key, server, id, source, hash, int64(len(data)), 1<<20, 4<<20)
	}
	one, e := capture(a, legacy)
	if e != nil || !one.Manifest.Locked || one.Manifest.SHA256 != sum(data) {
		t.Fatal(one, e)
	}
	two, e := capture(b, legacy)
	if e != nil || one.Manifest.Chunks[0].ID == two.Manifest.Chunks[0].ID {
		t.Fatal("tenant separation failed", e)
	}
	again, e := capture(a, legacy)
	if e != nil || again.Manifest.SHA256 != one.Manifest.SHA256 {
		t.Fatal(e)
	}
	if _, e = capture(a, "wrong"); e == nil {
		t.Fatal("accepted incorrect checksum")
	}
}

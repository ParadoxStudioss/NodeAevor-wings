package stage08vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func fixture(t *testing.T, quota int64) (*Vault, []byte) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	v, err := Open(root, key, 4*chunkSize, quota)
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}
func capture(t *testing.T, v *Vault, id, parent string, locked bool, data []byte) CaptureResult {
	t.Helper()
	r, err := v.Capture(context.Background(), id, parent, locked, sum(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func TestCaptureIncrementalAndRestore(t *testing.T) {
	v, key := fixture(t, 16*chunkSize)
	ctx := context.Background()
	first := append(bytes.Repeat([]byte("A"), chunkSize), []byte("original")...)
	second := append(bytes.Repeat([]byte("A"), chunkSize), []byte("changed")...)
	a := capture(t, v, "full", "", true, first)
	b := capture(t, v, "incremental", "full", false, second)
	if a.NewChunks != 2 || b.NewChunks != 1 || b.ReusedChunks != 1 || b.Manifest.Parent != "full" {
		t.Fatalf("unexpected capture results: %+v %+v", a, b)
	}
	reopened, err := Open(v.root, key, 4*chunkSize, 16*chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	m, err := reopened.Verify(ctx, "incremental")
	if err != nil || m.SHA256 != sum(second) {
		t.Fatal(m, err)
	}
	dest := t.TempDir()
	os.Chmod(dest, 0700)
	path := filepath.Join(dest, "restored.tar.gz")
	if err = reopened.Export(ctx, "incremental", path); err != nil {
		t.Fatal(err)
	}
	actual, _ := os.ReadFile(path)
	if !bytes.Equal(actual, second) {
		t.Fatal("wrong restored bytes")
	}
	if err = reopened.Export(ctx, "incremental", path); !errors.Is(err, ErrConflict) {
		t.Fatal("export overwrite not blocked", err)
	}
	sealed, _ := os.ReadFile(filepath.Join(v.root, "chunks", a.Manifest.Chunks[0].ID))
	if bytes.Contains(sealed, bytes.Repeat([]byte("A"), 64)) {
		t.Fatal("plaintext in sealed chunk")
	}
	manifest, _ := os.ReadFile(filepath.Join(v.root, "manifests", "full"))
	if bytes.Contains(manifest, []byte(sum(first))) {
		t.Fatal("plaintext manifest")
	}
}
func TestWrongKeyAndTamperedChunk(t *testing.T) {
	v, _ := fixture(t, 4*chunkSize)
	m := capture(t, v, "one", "", false, []byte("private"))
	other, err := Open(v.root, bytes.Repeat([]byte{8}, 32), 4*chunkSize, 4*chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Verify(context.Background(), "one"); !errors.Is(err, ErrIntegrity) {
		t.Fatal("wrong key accepted", err)
	}
	p := filepath.Join(v.root, "chunks", m.Manifest.Chunks[0].ID)
	raw, _ := os.ReadFile(p)
	raw[len(raw)-1] ^= 1
	os.Chmod(p, 0600)
	os.WriteFile(p, raw, 0600)
	os.Chmod(p, 0400)
	if _, err = v.Verify(context.Background(), "one"); !errors.Is(err, ErrIntegrity) {
		t.Fatal("tamper accepted", err)
	}
	dest := t.TempDir()
	os.Chmod(dest, 0700)
	out := filepath.Join(dest, "out")
	if err = v.Export(context.Background(), "one", out); err == nil {
		t.Fatal("tampered export")
	}
	if _, err = os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial output published")
	}
}
func TestInvalidCaptureNeverPublishesManifest(t *testing.T) {
	v, _ := fixture(t, 2*chunkSize)
	ctx := context.Background()
	data := []byte("sample")
	for _, tc := range []struct {
		id, parent, hash string
		data             []byte
	}{{"badsha", "", sum([]byte("different")), data}, {"missing", "absent", sum(data), data}, {"oversize", "", sum(bytes.Repeat([]byte{1}, 4*chunkSize+1)), bytes.Repeat([]byte{1}, 4*chunkSize+1)}, {"empty", "", sum(nil), nil}} {
		t.Run(tc.id, func(t *testing.T) {
			if _, err := v.Capture(ctx, tc.id, tc.parent, false, tc.hash, bytes.NewReader(tc.data)); err == nil {
				t.Fatal("invalid capture accepted")
			}
			if _, err := os.Stat(filepath.Join(v.root, "manifests", tc.id)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid manifest published")
			}
		})
	}
}
func TestMissingParentAndLockedRetention(t *testing.T) {
	v, _ := fixture(t, 8*chunkSize)
	capture(t, v, "base", "", false, []byte("base"))
	capture(t, v, "child", "base", false, []byte("child"))
	capture(t, v, "locked", "", true, []byte("locked"))
	capture(t, v, "oldleaf", "", false, []byte("oldleaf"))
	capture(t, v, "znew", "", false, []byte("new"))
	plan, err := v.RetentionPlan(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range plan {
		if id == "base" || id == "locked" {
			t.Fatal("protected retention target", id)
		}
	}
	os.Remove(filepath.Join(v.root, "manifests", "base"))
	if _, err = v.Verify(context.Background(), "child"); err == nil {
		t.Fatal("broken lineage accepted")
	}
}
func TestCancelledAndBusy(t *testing.T) {
	v, _ := fixture(t, 4*chunkSize)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Capture(ctx, "cancelled", "", false, sum([]byte("x")), bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("cancelled capture accepted")
	}
	unlock, err := v.lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err = v.Verify(context.Background(), "none"); err == nil {
		t.Fatal("parallel lock allowed")
	}
}
func TestSymlinkAndQuota(t *testing.T) {
	v, _ := fixture(t, 64)
	data := bytes.Repeat([]byte("x"), 100)
	if _, err := v.Capture(context.Background(), "large", "", false, sum(data), bytes.NewReader(data)); !errors.Is(err, ErrQuota) {
		t.Fatal("quota not enforced", err)
	}
	os.Symlink("/etc/passwd", filepath.Join(v.root, "manifests", "unsafe"))
	if _, err := v.Verify(context.Background(), "unsafe"); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := v.Verify(context.Background(), ""); err == nil {
		t.Fatal("empty id accepted")
	}
}

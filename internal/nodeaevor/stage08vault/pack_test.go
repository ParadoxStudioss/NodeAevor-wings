package stage08vault

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPortableSealedPack(t *testing.T) {
	v, key := fixture(t, 16*chunkSize)
	ctx := context.Background()
	first := []byte("this is private archive one")
	second := []byte("this is private archive two")
	capture(t, v, "parent", "", true, first)
	capture(t, v, "child", "parent", false, second)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	file := filepath.Join(dir, "replica.sealed")
	receipt, err := v.Pack(ctx, "child", file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || receipt.SHA256 != sum(raw) || receipt.Size != int64(len(raw)) || bytes.Contains(raw, first) || bytes.Contains(raw, second) {
		t.Fatal("bad sealed pack")
	}
	root := t.TempDir()
	os.Chmod(root, 0700)
	other, err := Open(root, key, 4*chunkSize, 16*chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if err = other.ImportPack(ctx, "child", bytes.NewReader(raw), receipt.Size, receipt.SHA256); err != nil {
		t.Fatal(err)
	}
	m, err := other.Verify(ctx, "child")
	if err != nil || m.SHA256 != sum(second) {
		t.Fatal(m, err)
	}
	if err = other.ImportPack(ctx, "child", bytes.NewReader(raw), receipt.Size, receipt.SHA256); err != nil {
		t.Fatal("idempotent import failed", err)
	}
	raw[len(raw)-1] ^= 1
	if err = other.ImportPack(ctx, "child", bytes.NewReader(raw), receipt.Size, receipt.SHA256); err == nil {
		t.Fatal("tampered pack accepted")
	}
}
func TestPackRejectsTraversalAndWrongKey(t *testing.T) {
	v, _ := fixture(t, 4*chunkSize)
	ctx := context.Background()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0400, Size: 1, Typeflag: tar.TypeReg})
	tw.Write([]byte("x"))
	tw.Close()
	if err := v.ImportPack(ctx, "none", bytes.NewReader(buf.Bytes()), int64(buf.Len()), sum(buf.Bytes())); err == nil {
		t.Fatal("traversal accepted")
	}
	capture(t, v, "backup", "", false, []byte("data"))
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "sealed")
	r, err := v.Pack(ctx, "backup", path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	wrongRoot := t.TempDir()
	os.Chmod(wrongRoot, 0700)
	wrong, err := Open(wrongRoot, bytes.Repeat([]byte{9}, 32), 4*chunkSize, 4*chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if err = wrong.ImportPack(ctx, "backup", bytes.NewReader(b), r.Size, r.SHA256); err == nil {
		t.Fatal("wrong key accepted")
	}
	files, _ := os.ReadDir(filepath.Join(wrongRoot, "manifests"))
	if len(files) != 0 {
		t.Fatal("invalid manifest published")
	}
}

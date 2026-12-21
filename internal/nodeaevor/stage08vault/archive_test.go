package stage08vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func archiveFixture(t *testing.T, names []string) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for _, n := range names {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: 3, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("abc")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestBrowseSelective(t *testing.T) {
	v, _ := fixture(t, 16<<20)
	ctx := context.Background()
	b := archiveFixture(t, []string{"folder/a", "b"})
	capture(t, v, "backup", "", false, b)
	entries, e := v.Browse(ctx, "backup", 1<<20)
	if e != nil || len(entries) != 2 || entries[0].Path != "folder/a" {
		t.Fatal(entries, e)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	dst := filepath.Join(dir, "selected")
	if e = v.RecoverFile(ctx, "backup", "folder/a", dst, 1<<20); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(dst)
	if string(data) != "abc" {
		t.Fatal(string(data))
	}
	if e = v.RecoverFile(ctx, "backup", "b", dst, 1<<20); e == nil {
		t.Fatal("overwrote")
	}
	if _, e = v.Browse(ctx, "backup", 100); e == nil {
		t.Fatal("expanded bound")
	}
	for i, names := range [][]string{{"../evil"}, {"a", "a"}, {"/absolute"}} {
		id := []string{"badone", "badtwo", "badthree"}[i]
		capture(t, v, id, "", false, archiveFixture(t, names))
		if _, e = v.Browse(ctx, id, 1<<20); e == nil {
			t.Fatal("accepted", names)
		}
	}
}
func TestReviewedRetentionDeletion(t *testing.T) {
	v, _ := fixture(t, 16<<20)
	ctx := context.Background()
	data := []byte("shared")
	capture(t, v, "old", "", false, data)
	capture(t, v, "locked", "", true, []byte("locked"))
	capture(t, v, "parent", "", false, []byte("parent"))
	capture(t, v, "child", "parent", false, []byte("child"))
	capture(t, v, "znew", "", false, data) // Force deterministic ordering independent of timestamp seconds.
	if e := v.DeleteRetained(ctx, 1, "locked", sum([]byte("locked"))); e == nil {
		t.Fatal("locked removed")
	}
	if e := v.DeleteRetained(ctx, 1, "parent", sum([]byte("parent"))); e == nil {
		t.Fatal("parent removed")
	}
	if e := v.DeleteRetained(ctx, 1, "old", sum([]byte("bad"))); e == nil {
		t.Fatal("wrong digest")
	}
	if e := v.DeleteRetained(ctx, 1, "old", sum(data)); e != nil {
		t.Fatal(e)
	}
	if _, e := v.Verify(ctx, "znew"); e != nil {
		t.Fatal(e)
	}
	if _, e := v.Verify(ctx, "old"); e == nil {
		t.Fatal("old remained")
	}
}

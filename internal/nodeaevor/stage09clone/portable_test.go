package stage09clone

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortableAcrossRoots(t *testing.T) {
	src, p, _ := fixture(t)
	p.Version = 2
	p.DestinationNode = 2
	dst := t.TempDir()
	if e := os.Mkdir(filepath.Join(dst, p.Destination), 0700); e != nil {
		t.Fatal(e)
	}
	private := t.TempDir()
	if e := os.Chmod(private, 0700); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(private, "reviewed.tar.gz")
	ctx := context.Background()
	out, e := ExportPortable(ctx, src, file, p, true)
	if e != nil || out.Files != 1 || out.Bytes <= 0 {
		t.Fatalf("%+v %v", out, e)
	}
	if _, e = ExportPortable(ctx, src, file, p, true); e == nil {
		t.Fatal("overwrote package")
	}
	if _, e = ImportPortable(ctx, file, strings.Repeat("0", 64), private, dst, p, os.Getuid(), os.Getgid(), true); e == nil {
		t.Fatal("wrong digest accepted")
	}
	r, e := ImportPortable(ctx, file, out.SHA256, private, dst, p, os.Getuid(), os.Getgid(), true)
	if e != nil || !r.Complete {
		t.Fatalf("%+v %v", r, e)
	}
	b, e := os.ReadFile(filepath.Join(dst, p.Destination, p.Tree, p.Files[0].Path))
	if e != nil || string(b) != "hello" {
		t.Fatal("wrong destination bytes")
	}
	if _, e = ImportPortable(ctx, file, out.SHA256, private, dst, p, os.Getuid(), os.Getgid(), true); e == nil {
		t.Fatal("existing destination overwritten")
	}
	if _, e = ExecuteBetween(ctx, src, src, p, os.Getuid(), os.Getgid(), true); e == nil {
		t.Fatal("same roots accepted")
	}
	if _, e = Execute(ctx, src, p, os.Getuid(), os.Getgid(), true); e == nil {
		t.Fatal("legacy path accepted cross node")
	}
}

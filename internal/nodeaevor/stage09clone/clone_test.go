package stage09clone

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) (string, Plan, string) {
	t.Helper()
	root := t.TempDir()
	p := Plan{Version: 1, Source: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Destination: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", Owner: 1, Node: 1, Tree: "world", Reviewed: true, Bytes: 5, DestinationDiskBytes: 100}
	p.Files = []Entry{{Path: "region/data.bin", Size: 5, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("hello")))}}
	src := filepath.Join(root, p.Source, p.Tree, "region")
	if e := os.MkdirAll(src, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, p.Destination), 0700); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(src, "data.bin")
	if e := os.WriteFile(f, []byte("hello"), 0600); e != nil {
		t.Fatal(e)
	}
	return root, p, f
}
func TestCloneVerified(t *testing.T) {
	root, p, _ := fixture(t)
	b, _ := json.Marshal(p)
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	decoded, e := Decode(b, digest)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Decode(b, fmt.Sprintf("%064d", 0)); e == nil {
		t.Fatal("wrong digest")
	}
	r, e := Execute(context.Background(), root, decoded, os.Getuid(), os.Getgid(), true)
	if e != nil || !r.Complete || r.Files != 1 || r.Bytes != 5 {
		t.Fatalf("%+v %v", r, e)
	}
	target := filepath.Join(root, p.Destination, p.Tree, p.Files[0].Path)
	got, e := os.ReadFile(target)
	if e != nil || string(got) != "hello" {
		t.Fatal("incorrect copy")
	}
	if _, e = Execute(context.Background(), root, p, os.Getuid(), os.Getgid(), true); e == nil {
		t.Fatal("overwrite accepted")
	}
	got, _ = os.ReadFile(target)
	if string(got) != "hello" {
		t.Fatal("modified existing data")
	}
}
func TestCloneRejects(t *testing.T) {
	for _, name := range []string{"symlink", "hardlink", "hash", "quota", "cancel", "online", "traversal", "secret", "collision"} {
		t.Run(name, func(t *testing.T) {
			root, p, f := fixture(t)
			ctx := context.Background()
			offline := true
			switch name {
			case "symlink":
				os.Remove(f)
				os.Symlink("/etc/passwd", f)
			case "hardlink":
				if e := os.Link(f, f+"2"); e != nil {
					t.Fatal(e)
				}
			case "hash":
				p.Files[0].SHA256 = fmt.Sprintf("%064d", 0)
			case "quota":
				p.DestinationDiskBytes = 6
				if e := os.WriteFile(filepath.Join(root, p.Destination, "existing"), []byte("xx"), 0600); e != nil {
					t.Fatal(e)
				}
			case "cancel":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "online":
				offline = false
			case "traversal":
				p.Files[0].Path = "../escape"
			case "secret":
				p.Files[0].Path = "config.yml"
			case "collision":
				p.Files = append(p.Files, Entry{Path: "region", Size: 0, SHA256: p.Files[0].SHA256})
			}
			r, e := Execute(ctx, root, p, os.Getuid(), os.Getgid(), offline)
			if e == nil || r.Complete {
				t.Fatalf("accepted: %+v %v", r, e)
			}
		})
	}
}

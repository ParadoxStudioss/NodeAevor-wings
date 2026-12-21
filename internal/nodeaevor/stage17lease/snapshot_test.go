package stage17lease

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, string) {
	root := t.TempDir()
	job := t.TempDir()
	if e := os.Chmod(job, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, "world"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "world", "level.dat"), []byte("world"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "server.properties"), []byte("level-name=world\n"), 0640); e != nil {
		t.Fatal(e)
	}
	return root, job
}
func TestSnapshotRoundTrip(t *testing.T) {
	root, job := fixture(t)
	r, e := Capture(context.Background(), root, job, 1024)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(filepath.Join(job, "snapshot.tar"))
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(data)
	if r.ArchiveSHA256 != hex.EncodeToString(h[:]) || r.ArchiveBytes != int64(len(data)) {
		t.Fatal("wrong archive checksum")
	}
	f, e := os.Open(filepath.Join(job, "snapshot.tar"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	contents := map[string]string{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		contents[h.Name] = string(b)
	}
	if contents["world/level.dat"] != "world" || contents["server.properties"] != "level-name=world\n" {
		t.Fatal(contents)
	}
	if _, e = Capture(context.Background(), root, job, 1024); e == nil {
		t.Fatal("overwrite allowed")
	}
}
func TestSnapshotRejectsUnsafeSource(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "size", "alias", "cancel", "overlap"} {
		t.Run(kind, func(t *testing.T) {
			root, job := fixture(t)
			ctx := context.Background()
			limit := int64(1024)
			switch kind {
			case "symlink":
				if e := os.Symlink("world/level.dat", filepath.Join(root, "alias")); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(filepath.Join(root, "world/level.dat"), filepath.Join(root, "alias")); e != nil {
					t.Fatal(e)
				}
			case "size":
				limit = 1
			case "alias":
				if e := os.WriteFile(filepath.Join(root, "WORLD"), []byte("alias"), 0600); e != nil {
					t.Fatal(e)
				}
			case "cancel":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "overlap":
				job = filepath.Join(root, "backup")
				if e := os.Mkdir(job, 0700); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := Capture(ctx, root, job, limit); e == nil {
				t.Fatal("unsafe snapshot accepted")
			}
			if _, e := os.Stat(filepath.Join(job, "snapshot.tar")); !os.IsNotExist(e) {
				t.Fatal("failed snapshot published")
			}
		})
	}
}

func TestStoredArchiveTamper(t *testing.T) {
	root, job := fixture(t)
	result, err := Capture(context.Background(), root, job, 1024)
	if err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{Server: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Attempt: strings.Repeat("a", 32), Plan: strings.Repeat("b", 64), State: "snapshot_ready", Observed: 1, ArchiveSHA256: result.ArchiveSHA256, InventorySHA256: result.InventorySHA256, ArchiveBytes: result.ArchiveBytes}
	if err = VerifyStoredArchive(context.Background(), job, receipt); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(job, "snapshot.tar"), os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte("tamper"), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err = VerifyStoredArchive(context.Background(), job, receipt); err == nil {
		t.Fatal("tamper accepted")
	}
}

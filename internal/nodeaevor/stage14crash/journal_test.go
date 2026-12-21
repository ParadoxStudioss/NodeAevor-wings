package stage14crash

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const uuid = "12345678-1234-1234-1234-123456789abc"

func TestJournal(t *testing.T) {
	root := t.TempDir()
	if _, ok := Observe(root, uuid, 1000, true); ok {
		t.Fatal("absence was reported as known")
	}
	for _, at := range []int64{1000, 1010, 1020} {
		if err := Record(root, uuid, at); err != nil {
			t.Fatal(err)
		}
	}
	v, ok := Observe(root, uuid, 1020, false)
	if !ok || v.Count != 3 || v.Running {
		t.Fatal(v, ok)
	}
	v, ok = Observe(root, uuid, 1320, true)
	if !ok || v.Count != 0 || !v.Running {
		t.Fatal(v, ok)
	}
	if _, ok = Observe(root, uuid, 1015, true); ok {
		t.Fatal("clock regression")
	}
	if err := Record(root, "../../bad", 1040); err == nil {
		t.Fatal("path accepted")
	}
	if err := os.Chmod(filepath.Join(root, "nodeaevor-crash-journal", uuid+".json"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok = Observe(root, uuid, 1040, true); ok {
		t.Fatal("insecure file accepted")
	}
}
func TestConcurrent(t *testing.T) {
	root := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Record(root, uuid, 1000); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	v, ok := Observe(root, uuid, 1000, false)
	if !ok || v.Count != 32 {
		t.Fatal(v, ok)
	}
}
func TestSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "nodeaevor-crash-journal")); err != nil {
		t.Fatal(err)
	}
	if err := Record(root, uuid, 1000); err == nil {
		t.Fatal("symlink accepted")
	}
}

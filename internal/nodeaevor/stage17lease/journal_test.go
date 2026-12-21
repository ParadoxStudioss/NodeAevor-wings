package stage17lease

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const server = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

func TestDurableAttempt(t *testing.T) {
	root := t.TempDir()
	a, p := strings.Repeat("a", 32), strings.Repeat("b", 64)
	if _, e := Active(root, server); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	job, e := Begin(root, server, a, p)
	if e != nil {
		t.Fatal(e)
	}
	if job == "" {
		t.Fatal("missing job")
	}
	r, e := Active(root, server)
	if e != nil || r.Attempt != a {
		t.Fatal(r, e)
	}
	if _, e = Begin(root, server, strings.Repeat("c", 32), p); e == nil {
		t.Fatal("second active lease")
	}
	bad := r
	bad.Attempt = strings.Repeat("c", 32)
	bad.State = "aborted"
	if Finish(root, bad) == nil {
		t.Fatal("wrong attempt retired lease")
	}
	r.State = "aborted"
	r.Observed = time.Now().Unix()
	if e = Finish(root, r); e != nil {
		t.Fatal(e)
	}
	if _, e = Active(root, server); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	got, e := JobReceipt(root, server, a)
	if e != nil || got != r {
		t.Fatal(got, e)
	}
	if _, e = Begin(root, server, a, p); e == nil {
		t.Fatal("attempt replayed")
	}
}
func TestCorruptJournalBlocks(t *testing.T) {
	root := t.TempDir()
	job, e := Begin(root, server, strings.Repeat("a", 32), strings.Repeat("b", 64))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(filepath.Dir(job), "active.json"), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Active(root, server); e == nil || errors.Is(e, os.ErrNotExist) {
		t.Fatal("corruption treated as free")
	}
}

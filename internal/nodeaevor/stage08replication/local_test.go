package stage08replication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func localFixture(t *testing.T) (*LocalDestination, Manifest, []byte) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := NewLocalDestination("local", root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("sealed disposable backup")
	return d, Manifest{ArtifactID: "example", Size: int64(len(data)), SHA256: sha256.Sum256(data)}, data
}
func TestLocalDestinationRoundTrip(t *testing.T) {
	d, m, data := localFixture(t)
	ctx := context.Background()
	source := &memorySource{content: data}
	r, err := Replicate(ctx, m, 1024, source, []Destination{d})
	if err != nil || r[0].State != StateVerified {
		t.Fatalf("%v %v", r, err)
	}
	p, _ := d.final(m)
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong artifact")
	}
	i, _ := os.Stat(p)
	if i.Mode().Perm() != 0400 {
		t.Fatal("not read-only")
	}
	entries, _ := os.ReadDir(d.root)
	if len(entries) != 1 {
		t.Fatal("staging not cleaned")
	}
	r, err = Replicate(ctx, m, 1024, source, []Destination{d})
	if err != nil || r[0].State != StateAlreadyVerified || source.opens != 1 {
		t.Fatal("not idempotent")
	}
}
func TestLocalConflictAndAbort(t *testing.T) {
	d, m, data := localFixture(t)
	ctx := context.Background()
	p, _ := d.final(m)
	if err := os.WriteFile(p, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Replicate(ctx, m, 1024, &memorySource{content: data}, []Destination{d})
	if err != nil || r[0].State != StateConflict {
		t.Fatal(r, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != "different" {
		t.Fatal("overwrote conflict")
	}
	os.Remove(p)
	r, err = Replicate(ctx, m, 1024, &memorySource{content: []byte("bad")}, []Destination{d})
	if err != nil || r[0].State != StateFailed {
		t.Fatal(r, err)
	}
	entries, _ := os.ReadDir(d.root)
	if len(entries) != 0 {
		t.Fatal("orphan after integrity failure")
	}
}
func TestLocalPathAndLinkRefusal(t *testing.T) {
	d, m, data := localFixture(t)
	ctx := context.Background()
	p, _ := d.final(m)
	external := filepath.Join(t.TempDir(), "target")
	os.WriteFile(external, data, 0600)
	if err := os.Symlink(external, p); err != nil {
		t.Fatal(err)
	}
	r, err := Replicate(ctx, m, 1024, &memorySource{content: data}, []Destination{d})
	if err != nil || r[0].State != StateUnknown {
		t.Fatal(r, err)
	}
	got, _ := os.ReadFile(external)
	if !bytes.Equal(got, data) {
		t.Fatal("target changed")
	}
	m.ArtifactID = "../escape"
	if _, err = d.Begin(ctx, m); err == nil {
		t.Fatal("traversal")
	}
	public := filepath.Join(t.TempDir(), "public")
	if err := os.Mkdir(public, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = NewLocalDestination("bad", public); err == nil {
		t.Fatal("accepted non-private root")
	}
}
func TestLocalExclusivePublication(t *testing.T) {
	d, m, data := localFixture(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	results := make(chan State, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := Replicate(ctx, m, 1024, &memorySource{content: data}, []Destination{d})
			if err != nil {
				t.Error(err)
				return
			}
			results <- r[0].State
		}()
	}
	wg.Wait()
	close(results)
	verified := 0
	for state := range results {
		if state == StateVerified {
			verified++
		} else if state != StateAlreadyVerified && state != StateUnknown {
			t.Fatal(state)
		}
	}
	if verified != 1 {
		t.Fatal("expected one publisher", verified)
	}
	p, _ := d.final(m)
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("corruption")
	}
}

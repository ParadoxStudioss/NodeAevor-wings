package stage08replication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Filesystem transport tests the remote staging protocol, not the SSH wire implementation.
type fixtureTransport struct{ root string }

func (f fixtureTransport) path(p string) string                 { return filepath.Join(f.root, filepath.Base(p)) }
func (f fixtureTransport) Close() error                         { return nil }
func (f fixtureTransport) Lstat(p string) (os.FileInfo, error)  { return os.Lstat(f.path(p)) }
func (f fixtureTransport) Open(p string) (io.ReadCloser, error) { return os.Open(f.path(p)) }
func (f fixtureTransport) CreateExclusive(p string) (RemoteFile, error) {
	return os.OpenFile(f.path(p), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}
func (f fixtureTransport) HardLink(a, b string) error { return os.Link(f.path(a), f.path(b)) }
func (f fixtureTransport) Remove(p string) error      { return os.Remove(f.path(p)) }

type sftpFixtureSource []byte

func (s sftpFixtureSource) Open(context.Context, Manifest) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s)), nil
}
func TestSFTPStagingProtocol(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	d, e := NewSFTPDestination("remote", "/private", func(context.Context) (SFTPTransport, error) { return fixtureTransport{root}, nil })
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("sealed archive")
	m := Manifest{ArtifactID: "backup", Size: int64(len(data)), SHA256: sha256.Sum256(data)}
	run := func() State {
		r, e := Replicate(ctx, m, 1024, sftpFixtureSource(data), []Destination{d})
		if e != nil || len(r) != 1 {
			t.Fatal(r, e)
		}
		return r[0].State
	}
	if s := run(); s != StateVerified {
		t.Fatal(s)
	}
	if s := run(); s != StateAlreadyVerified {
		t.Fatal(s)
	}
	final := filepath.Join(root, "backup.sealed")
	b, e := os.ReadFile(final)
	if e != nil || !bytes.Equal(b, data) {
		t.Fatal(e)
	}
	if e = os.Chmod(final, 0600); e != nil {
		t.Fatal(e)
	}
	if s := run(); s != StateConflict {
		t.Fatal(s)
	}
	m.ArtifactID = "race"
	stage, e := d.Begin(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = stage.Write(data); e != nil {
		t.Fatal(e)
	}
	if e = stage.Seal(ctx); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "race.sealed"), []byte("original"), 0400); e != nil {
		t.Fatal(e)
	}
	if e = stage.Publish(ctx); e == nil {
		t.Fatal("overwrote final")
	}
	b, _ = os.ReadFile(filepath.Join(root, "race.sealed"))
	if string(b) != "original" {
		t.Fatal("overwritten")
	}
}

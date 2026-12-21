package stage08replication

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// LocalDestination is a real filesystem adapter for sealed artifacts. Root must
// be a dedicated operator-owned directory (0700), never a server-writable path.
// Publication uses an atomic no-replace hard link on the same filesystem.
// Only callers that already authenticated the tenant/manifest may use this.
type LocalDestination struct{ id, root string }

func NewLocalDestination(id, root string) (*LocalDestination, error) {
	if !validID.MatchString(id) || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrInvalidRequest
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return nil, ErrInvalidRequest
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrInvalidRequest
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, ErrInvalidRequest
	}
	return &LocalDestination{id, root}, nil
}
func (d *LocalDestination) ID() string { return d.id }
func (d *LocalDestination) final(m Manifest) (string, error) {
	if !validID.MatchString(m.ArtifactID) || m.Size <= 0 {
		return "", ErrInvalidRequest
	}
	return filepath.Join(d.root, m.ArtifactID+".sealed"), nil
}
func openRegular(path string) (*os.File, error) {
	// Linux Wings: refuse symlinks, directories, and FIFOs without blocking.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() {
		f.Close()
		return nil, ErrIntegrity
	}
	return f, nil
}
func (d *LocalDestination) Inspect(ctx context.Context, m Manifest) (Inspection, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	path, err := d.final(m)
	if err != nil {
		return 0, err
	}
	f, err := openRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return Absent, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if err := copyVerified(ctx, m, f, io.Discard); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if errors.Is(err, ErrIntegrity) {
			return Conflicting, nil
		}
		return 0, err
	}
	return Matching, nil
}
func (d *LocalDestination) Begin(ctx context.Context, m Manifest) (Stage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dest, err := d.final(m)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(d.root, ".replica-*")
	if err != nil {
		return nil, err
	}
	return &localStage{file: f, temp: f.Name(), dest: dest, root: d.root}, nil
}

type localStage struct {
	file              *os.File
	temp, dest, root  string
	sealed, published bool
}

func (s *localStage) Write(p []byte) (int, error) {
	if s.sealed || s.file == nil {
		return 0, ErrInvalidRequest
	}
	return s.file.Write(p)
}
func (s *localStage) Seal(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.file == nil || s.sealed {
		return ErrInvalidRequest
	}
	if err := s.file.Chmod(0400); err != nil {
		return err
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	err := s.file.Close()
	s.file = nil
	if err != nil {
		return err
	}
	s.sealed = true
	return nil
}
func (s *localStage) OpenVerifiedCandidate(ctx context.Context) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.sealed || s.published {
		return nil, ErrInvalidRequest
	}
	return openRegular(s.temp)
}
func (s *localStage) Publish(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.sealed || s.published {
		return ErrInvalidRequest
	}
	if err := os.Link(s.temp, s.dest); err != nil {
		return err
	}
	s.published = true
	// If sync/unlink fails, caller must reconcile; never remove final on error.
	if err := syncDir(s.root); err != nil {
		return err
	}
	if err := os.Remove(s.temp); err != nil {
		return err
	}
	return syncDir(s.root)
}
func (s *localStage) Abort(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.published {
		return ErrInvalidRequest
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	err := os.Remove(s.temp)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.root)
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

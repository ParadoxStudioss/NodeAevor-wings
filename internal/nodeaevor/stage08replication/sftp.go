package stage08replication

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

// SFTPTransport is a pinned, operator-configured session. HardLink must provide
// exclusive publication (OpenSSH hardlink extension), never POSIX rename.
type SFTPTransport interface {
	Close() error
	Lstat(string) (os.FileInfo, error)
	Open(string) (io.ReadCloser, error)
	CreateExclusive(string) (RemoteFile, error)
	HardLink(string, string) error
	Remove(string) error
}
type RemoteFile interface {
	io.WriteCloser
	Chmod(os.FileMode) error
	Sync() error
}
type SFTPDial func(context.Context) (SFTPTransport, error)
type SFTPDestination struct {
	id, root string
	dial     SFTPDial
}

func NewSFTPDestination(id, root string, dial SFTPDial) (*SFTPDestination, error) {
	if !validID.MatchString(id) || !strings.HasPrefix(root, "/") || root == "/" || path.Clean(root) != root || strings.ContainsAny(root, "\x00\r\n\\") || dial == nil {
		return nil, ErrInvalidRequest
	}
	return &SFTPDestination{id, root, dial}, nil
}
func (d *SFTPDestination) ID() string { return d.id }
func (d *SFTPDestination) final(m Manifest) (string, error) {
	if !validID.MatchString(m.ArtifactID) || m.Size <= 0 {
		return "", ErrInvalidRequest
	}
	return path.Join(d.root, m.ArtifactID+".sealed"), nil
}
func (d *SFTPDestination) Inspect(ctx context.Context, m Manifest) (Inspection, error) {
	final, err := d.final(m)
	if err != nil {
		return 0, err
	}
	s, err := d.dial(ctx)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	st, err := s.Lstat(final)
	if errors.Is(err, os.ErrNotExist) {
		return Absent, nil
	}
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0400 || st.Size() != m.Size {
		return Conflicting, nil
	}
	f, err := s.Open(final)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if err = copyVerified(ctx, m, f, io.Discard); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return Conflicting, nil
	}
	return Matching, nil
}
func (d *SFTPDestination) Begin(ctx context.Context, m Manifest) (Stage, error) {
	final, err := d.final(m)
	if err != nil {
		return nil, err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return nil, err
	}
	tmp := path.Join(d.root, ".replica-"+hex.EncodeToString(random[:]))
	s, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	f, err := s.CreateExclusive(tmp)
	if err != nil {
		s.Close()
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		s.Close()
		return nil, err
	}
	return &sftpStage{d: d, s: s, f: f, tmp: tmp, final: final}, nil
}

type sftpStage struct {
	d                 *SFTPDestination
	s                 SFTPTransport
	f                 RemoteFile
	tmp, final        string
	sealed, published bool
}

func (s *sftpStage) Write(p []byte) (int, error) {
	if s.f == nil || s.sealed {
		return 0, ErrInvalidRequest
	}
	return s.f.Write(p)
}
func (s *sftpStage) Seal(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.f == nil || s.sealed {
		return ErrInvalidRequest
	}
	if err := s.f.Chmod(0400); err != nil {
		return err
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	err := s.f.Close()
	s.f = nil
	if err != nil {
		return err
	}
	s.sealed = true
	return nil
}
func (s *sftpStage) OpenVerifiedCandidate(ctx context.Context) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.sealed || s.published {
		return nil, ErrInvalidRequest
	}
	st, err := s.s.Lstat(s.tmp)
	if err != nil || !st.Mode().IsRegular() {
		return nil, ErrIntegrity
	}
	return s.s.Open(s.tmp)
}
func (s *sftpStage) Publish(ctx context.Context) error {
	defer s.s.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.sealed || s.published {
		return ErrInvalidRequest
	}
	if err := s.s.HardLink(s.tmp, s.final); err != nil {
		return err
	}
	s.published = true
	return s.s.Remove(s.tmp)
}
func (s *sftpStage) Abort(ctx context.Context) error {
	if s.published {
		return ErrInvalidRequest
	}
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
	_ = s.s.Close()
	session, err := s.d.dial(ctx)
	if err != nil {
		return err
	}
	defer session.Close()
	err = session.Remove(s.tmp)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

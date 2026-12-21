package stage17lease

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

const MaxSnapshotBytes int64 = 20 * 1024 * 1024 * 1024
const MaxSnapshotEntries = 100000

type Entry struct {
	Path      string `json:"path"`
	Directory bool   `json:"directory"`
	Mode      int64  `json:"mode"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	Mtime     int64  `json:"mtime_ns"`
}
type Snapshot struct {
	ArchiveSHA256   string
	InventorySHA256 string
	ArchiveBytes    int64
}
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}
func safeRelative(name string) bool {
	if !utf8.ValidString(name) || len(name) == 0 || len(name) > 512 || strings.ContainsAny(name, "\\:\x00") || filepath.IsAbs(name) || filepath.ToSlash(filepath.Clean(name)) != name {
		return false
	}
	for _, s := range strings.Split(name, "/") {
		if s == "." || s == ".." || s == "" || len(s) > 255 {
			return false
		}
		for _, r := range s {
			if r < 32 || r == 127 {
				return false
			}
		}
	}
	return true
}
func stat(info os.FileInfo) (*syscall.Stat_t, error) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("unsupported filesystem stat")
	}
	return s, nil
}
func same(a, b os.FileInfo) bool {
	sa, ea := stat(a)
	sb, eb := stat(b)
	return ea == nil && eb == nil && sa.Ctim == sb.Ctim && sa.Uid == sb.Uid && sa.Gid == sb.Gid && os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime() == b.ModTime()
}
func openRegular(path string, before os.FileInfo) (*os.File, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	now, e := f.Stat()
	if e != nil || !now.Mode().IsRegular() || !same(before, now) {
		f.Close()
		return nil, errors.New("file changed before capture")
	}
	s, e := stat(now)
	if e != nil || s.Nlink != 1 {
		f.Close()
		return nil, errors.New("linked file refused")
	}
	return f, nil
}
func scan(ctx context.Context, root string, w *tar.Writer, limit int64) ([]Entry, error) {
	actual, e := filepath.EvalSymlinks(root)
	if e != nil || actual != root {
		return nil, errors.New("unsafe snapshot root")
	}
	base, e := os.Lstat(root)
	if e != nil || !base.IsDir() {
		return nil, errors.New("snapshot root unavailable")
	}
	rootStat, e := stat(base)
	if e != nil {
		return nil, e
	}
	rows := []Entry{}
	seen := map[string]bool{}
	var total int64
	e = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if p == root {
			return nil
		}
		rel, e := filepath.Rel(root, p)
		if e != nil || !safeRelative(rel) || seen[strings.ToLower(rel)] || len(rows) >= MaxSnapshotEntries {
			return errors.New("unsafe, aliased or excessive snapshot paths")
		}
		seen[strings.ToLower(rel)] = true
		i, e := d.Info()
		if e != nil {
			return e
		}
		s, e := stat(i)
		if e != nil || s.Dev != rootStat.Dev || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("unsupported mounted or privileged file")
		}
		if !i.IsDir() && (!i.Mode().IsRegular() || s.Nlink != 1) {
			return errors.New("nonregular or linked snapshot member")
		}
		row := Entry{Path: rel, Directory: i.IsDir(), Mode: int64(i.Mode().Perm()), UID: int(s.Uid), GID: int(s.Gid), Mtime: i.ModTime().UnixNano()}
		if !i.IsDir() {
			row.Size = i.Size()
			if row.Size < 0 || row.Size > limit-total {
				return errors.New("snapshot size limit")
			}
			total += row.Size
		}
		if w != nil {
			h, e := tar.FileInfoHeader(i, "")
			if e != nil {
				return e
			}
			h.Name = rel
			h.Uname = ""
			h.Gname = ""
			h.Format = tar.FormatPAX
			h.AccessTime = timeZero
			h.ChangeTime = timeZero
			if e = w.WriteHeader(h); e != nil {
				return e
			}
		}
		if !i.IsDir() {
			f, e := openRegular(p, i)
			if e != nil {
				return e
			}
			digest := sha256.New()
			var out io.Writer = digest
			if w != nil {
				out = io.MultiWriter(digest, w)
			}
			n, e := io.Copy(out, io.LimitReader(contextReader{ctx, f}, row.Size+1))
			after, statErr := f.Stat()
			f.Close()
			if e != nil || statErr != nil || n != row.Size || !same(i, after) {
				return errors.New("file changed during capture")
			}
			row.SHA256 = hex.EncodeToString(digest.Sum(nil))
		}
		rows = append(rows, row)
		return nil
	})
	return rows, e
}

// timeZero is deliberately kept zero for deterministic tar metadata.
var timeZero = (tar.Header{}).ModTime

func inventoryHash(rows []Entry) (string, error) {
	raw, e := json.Marshal(rows)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
func readArchive(ctx context.Context, p string, rows []Entry) (Snapshot, error) {
	f, e := os.Open(p)
	if e != nil {
		return Snapshot{}, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return Snapshot{}, e
	}
	hash := sha256.New()
	r := tar.NewReader(io.TeeReader(contextReader{ctx, f}, hash))
	index := 0
	for {
		h, e := r.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return Snapshot{}, e
		}
		if index >= len(rows) {
			return Snapshot{}, errors.New("unexpected archive entry")
		}
		row := rows[index]
		index++
		if h.Name != row.Path || h.Mode != row.Mode || h.Uid != row.UID || h.Gid != row.GID || h.ModTime.UnixNano() != row.Mtime || h.Size != row.Size || (row.Directory && h.Typeflag != tar.TypeDir) || (!row.Directory && h.Typeflag != tar.TypeReg) {
			return Snapshot{}, errors.New("archive metadata mismatch")
		}
		if !row.Directory {
			d := sha256.New()
			n, e := io.Copy(d, r)
			if e != nil || n != row.Size || hex.EncodeToString(d.Sum(nil)) != row.SHA256 {
				return Snapshot{}, errors.New("archive content mismatch")
			}
		}
	}
	if index != len(rows) {
		return Snapshot{}, errors.New("archive entry count mismatch")
	}
	if _, e = io.Copy(hash, contextReader{ctx, f}); e != nil {
		return Snapshot{}, e
	}
	inv, e := inventoryHash(rows)
	if e != nil {
		return Snapshot{}, e
	}
	return Snapshot{hex.EncodeToString(hash.Sum(nil)), inv, i.Size()}, nil
}

// Capture writes an independent full archive, verifies its exact contents and
// compares a fresh source inventory. It never writes to the source directory.
// Callers must hold the authoritative stop and admission fence throughout.
func Capture(ctx context.Context, root, job string, limit int64) (Snapshot, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(job) || limit <= 0 || limit > MaxSnapshotBytes {
		return Snapshot{}, errors.New("invalid snapshot bounds")
	}
	rel, e := filepath.Rel(root, job)
	if e != nil || rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "..") {
		return Snapshot{}, errors.New("snapshot output overlaps source")
	}
	actual, e := filepath.EvalSymlinks(job)
	if e != nil || actual != job {
		return Snapshot{}, errors.New("unsafe backup directory")
	}
	i, e := os.Lstat(job)
	if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
		return Snapshot{}, errors.New("private backup directory required")
	}
	partial := filepath.Join(job, "snapshot.tar.partial")
	final := filepath.Join(job, "snapshot.tar")
	f, e := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return Snapshot{}, e
	}
	defer f.Close()
	w := tar.NewWriter(f)
	rows, e := scan(ctx, root, w, limit)
	if e != nil {
		return Snapshot{}, e
	}
	if e = w.Close(); e != nil {
		return Snapshot{}, e
	}
	if e = f.Sync(); e != nil {
		return Snapshot{}, e
	}
	if e = f.Close(); e != nil {
		return Snapshot{}, e
	}
	result, e := readArchive(ctx, partial, rows)
	if e != nil {
		return Snapshot{}, e
	}
	fresh, e := scan(ctx, root, nil, limit)
	if e != nil {
		return Snapshot{}, e
	}
	inv, e := inventoryHash(fresh)
	if e != nil || inv != result.InventorySHA256 {
		return Snapshot{}, errors.New("source changed during verification")
	}
	if e = os.Link(partial, final); e != nil {
		return Snapshot{}, e
	}
	if e = os.Remove(partial); e != nil {
		return Snapshot{}, e
	}
	if e = syncDir(job); e != nil {
		return Snapshot{}, e
	}
	return result, nil
}

// VerifyStoredArchive proves the retained archive still matches the terminal receipt.
func VerifyStoredArchive(ctx context.Context, job string, r Receipt) error {
	if r.State != "snapshot_ready" || !r.valid() {
		return errors.New("verified snapshot receipt required")
	}
	p := filepath.Join(job, "snapshot.tar")
	i, e := os.Lstat(p)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() != r.ArchiveBytes {
		return errors.New("invalid stored archive")
	}
	f, e := openRegular(p, i)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, contextReader{ctx, f})
	if e != nil || n != r.ArchiveBytes || hex.EncodeToString(h.Sum(nil)) != r.ArchiveSHA256 {
		return errors.New("stored archive checksum mismatch")
	}
	return nil
}

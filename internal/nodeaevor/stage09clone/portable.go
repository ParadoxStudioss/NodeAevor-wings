package stage09clone

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type PackageReceipt struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Files  int    `json:"files"`
}

func privateParent(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("canonical package path required")
	}
	dir := filepath.Dir(path)
	r, e := filepath.EvalSymlinks(dir)
	if e != nil || r != dir {
		return errors.New("unsafe package directory")
	}
	i, e := os.Lstat(dir)
	if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
		return errors.New("package parent must be private 0700")
	}
	return nil
}

// ExportPortable writes a private, exclusive archive of only the reviewed regular files.
// This is plaintext; use the encrypted vault or a trusted encrypted transport to move it.
func ExportPortable(ctx context.Context, root, target string, p Plan, offline bool) (PackageReceipt, error) {
	var r PackageReceipt
	if !offline || p.Version != 2 {
		return r, errors.New("offline version 2 plan required")
	}
	if e := p.Validate(); e != nil {
		return r, e
	}
	if e := privateParent(target); e != nil {
		return r, e
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return r, errors.New("canonical source root required")
	}
	resolved, e := filepath.EvalSymlinks(root)
	if e != nil || resolved != root {
		return r, errors.New("unsafe source root")
	}
	base, e := os.Open(root)
	if e != nil {
		return r, e
	}
	defer base.Close()
	src, e := openRelative(base, p.Source+"/"+p.Tree, true)
	if e != nil {
		return r, e
	}
	defer src.Close()
	f, e := os.CreateTemp(filepath.Dir(target), ".export-")
	if e != nil {
		return r, e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, h))
	tw := tar.NewWriter(gz)
	for _, entry := range p.Files {
		if e = ctx.Err(); e != nil {
			return r, e
		}
		input, e := openRelative(src, entry.Path, false)
		if e != nil {
			return r, e
		}
		st, e := input.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() != entry.Size {
			input.Close()
			return r, errors.New("source file changed")
		}
		raw, ok := st.Sys().(*syscall.Stat_t)
		if !ok || raw.Nlink != 1 {
			input.Close()
			return r, errors.New("hardlinked source rejected")
		}
		if e = tw.WriteHeader(&tar.Header{Name: entry.Path, Size: entry.Size, Mode: 0600, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); e != nil {
			input.Close()
			return r, e
		}
		fh := sha256.New()
		n, e := io.CopyN(io.MultiWriter(tw, fh), contextReader{ctx, input}, entry.Size)
		var extra [1]byte
		nn, ee := input.Read(extra[:])
		input.Close()
		if e != nil || n != entry.Size || nn != 0 || ee != io.EOF || hex.EncodeToString(fh.Sum(nil)) != entry.SHA256 {
			return r, errors.New("source checksum mismatch")
		}
		r.Files++
	}
	if e = tw.Close(); e != nil {
		return r, e
	}
	if e = gz.Close(); e != nil {
		return r, e
	}
	if e = f.Sync(); e != nil {
		return r, e
	}
	st, e := f.Stat()
	if e != nil {
		return r, e
	}
	r.Bytes = st.Size()
	r.SHA256 = hex.EncodeToString(h.Sum(nil))
	if e = f.Close(); e != nil {
		return r, e
	}
	if e = os.Link(f.Name(), target); e != nil {
		return r, e
	}
	dir, e := os.Open(filepath.Dir(target))
	if e != nil {
		return r, e
	}
	defer dir.Close()
	if e = dir.Sync(); e != nil {
		return r, e
	}
	return r, nil
}

// ImportPortable verifies exact package digest and every reviewed member into a private
// staging root, then invokes the no-overwrite clone path. Existing live data is never replaced.
func ImportPortable(ctx context.Context, source, digest, staging, volumes string, p Plan, uid, gid int, offline bool) (Receipt, error) {
	var r Receipt
	if !offline || p.Version != 2 || !hashRE.MatchString(digest) {
		return r, errors.New("offline version 2 plan and package hash required")
	}
	if e := p.Validate(); e != nil {
		return r, e
	}
	if e := privateParent(source); e != nil {
		return r, e
	}
	if !filepath.IsAbs(staging) || filepath.Clean(staging) != staging {
		return r, errors.New("canonical staging root required")
	}
	real, e := filepath.EvalSymlinks(staging)
	if e != nil || real != staging {
		return r, errors.New("unsafe staging root")
	}
	st, e := os.Lstat(staging)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return r, errors.New("private staging root required")
	}
	f, e := os.OpenFile(source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return r, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > MaxBytes+(64<<20) {
		return r, errors.New("unsafe package")
	}
	h := sha256.New()
	if _, e = io.Copy(h, contextReader{ctx, f}); e != nil || hex.EncodeToString(h.Sum(nil)) != digest {
		return r, errors.New("package checksum mismatch")
	}
	if _, e = f.Seek(0, 0); e != nil {
		return r, e
	}
	tmp, e := os.MkdirTemp(staging, "clone-")
	if e != nil {
		return r, e
	}
	defer os.RemoveAll(tmp)
	tree := filepath.Join(tmp, p.Source, p.Tree)
	if e = os.MkdirAll(tree, 0700); e != nil {
		return r, e
	}
	gz, e := gzip.NewReader(f)
	if e != nil {
		return r, e
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: p.Bytes + (64 << 20)}
	tr := tar.NewReader(bounded)
	expected := map[string]Entry{}
	for _, en := range p.Files {
		expected[en.Path] = en
	}
	seen := map[string]bool{}
	for {
		if e = ctx.Err(); e != nil {
			return r, e
		}
		header, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return r, e
		}
		entry, ok := expected[header.Name]
		if !ok || seen[header.Name] || header.Typeflag != tar.TypeReg || header.Size != entry.Size {
			return r, errors.New("unreviewed or duplicate archive member")
		}
		seen[header.Name] = true
		out := filepath.Join(tree, entry.Path)
		if e = os.MkdirAll(filepath.Dir(out), 0700); e != nil {
			return r, e
		}
		dest, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return r, e
		}
		fh := sha256.New()
		n, e := io.CopyN(io.MultiWriter(dest, fh), contextReader{ctx, tr}, entry.Size)
		if e == nil {
			e = dest.Sync()
		}
		ce := dest.Close()
		if e != nil || ce != nil || n != entry.Size || hex.EncodeToString(fh.Sum(nil)) != entry.SHA256 {
			return r, errors.New("archive member checksum mismatch")
		}
	}
	if len(seen) != len(expected) {
		return r, errors.New("package omits reviewed files")
	}
	if _, e = io.Copy(io.Discard, bounded); e != nil || bounded.N <= 0 {
		return r, errors.New("invalid archive footer or expansion")
	}
	if e = gz.Close(); e != nil {
		return r, e
	}
	if _, e = f.Seek(0, 0); e != nil {
		return r, e
	}
	h.Reset()
	if _, e = io.Copy(h, contextReader{ctx, f}); e != nil || fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return r, errors.New("package changed during extraction")
	}
	return ExecuteBetween(ctx, tmp, volumes, p, uid, gid, offline)
}

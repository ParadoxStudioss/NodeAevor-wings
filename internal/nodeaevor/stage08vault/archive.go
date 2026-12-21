package stage08vault

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ArchiveEntry is metadata only. Links and special files are never recoverable.
type ArchiveEntry struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Directory bool   `json:"directory"`
}

func archiveName(name string) (string, error) {
	name = strings.TrimSuffix(name, "/")
	name = strings.TrimPrefix(name, "./")
	if name == "" || name == "." || len(name) > 4096 || path.Clean(name) != name || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\\x00\r\n") {
		return "", ErrIntegrity
	}
	return name, nil
}

// walkArchive verifies the entire encrypted lineage and archive before exposing results.
// Verify first, then stream authenticated chunks under the same lock without a plaintext archive on disk.
func (v *Vault) walkArchive(ctx context.Context, id string, limit int64, visit func(ArchiveEntry, io.Reader) error) error {
	return v.walkArchiveMode(ctx, id, limit, false, "", visit)
}
func (v *Vault) walkArchiveMode(ctx context.Context, id string, limit int64, strict bool, expectedSHA string, visit func(ArchiveEntry, io.Reader) error) error {
	if limit <= 0 || limit > int64(chunkSize)*maxChunks {
		return errors.New("invalid expanded archive bound")
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	chain, err := v.chain(id)
	if err != nil {
		return err
	}
	if expectedSHA != "" && chain[0].SHA256 != expectedSHA {
		return ErrIntegrity
	}
	for _, m := range chain {
		if err = v.verify(ctx, m, nil); err != nil {
			return err
		}
	}
	input := bufio.NewReader(&archiveReader{ctx: ctx, v: v, chunks: chain[0].Chunks})
	gz, err := gzip.NewReader(input)
	if err != nil {
		return ErrIntegrity
	}
	defer gz.Close()
	gz.Multistream(false)
	bound := &io.LimitedReader{R: gz, N: limit + 1}
	tr := tar.NewReader(bound)
	seen := map[string]bool{}
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return ErrIntegrity
		}
		if h.Name == "./" || h.Name == "." {
			if h.Typeflag == tar.TypeDir {
				continue
			}
			return ErrIntegrity
		}
		n, e := archiveName(h.Name)
		if e != nil || seen[n] || len(seen) >= maxEntries || h.Size < 0 {
			return ErrIntegrity
		}
		seen[n] = true
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			if strict {
				return ErrIntegrity
			}
			continue
		}
		if h.Size > bound.N {
			return ErrIntegrity
		}
		if e = visit(ArchiveEntry{n, h.Size, h.Typeflag == tar.TypeDir}, tr); e != nil {
			return e
		}
		if _, e = io.Copy(io.Discard, tr); e != nil {
			return ErrIntegrity
		}
	}
	// Consume the remainder to validate gzip checksum and enforce expanded byte bound.
	if _, err = io.Copy(io.Discard, bound); err != nil || bound.N <= 0 {
		return ErrIntegrity
	}
	if _, err = input.Peek(1); err != io.EOF {
		return ErrIntegrity
	}
	return nil
}

type archiveReader struct {
	ctx    context.Context
	v      *Vault
	chunks []Chunk
	buf    *bytes.Reader
}

func (r *archiveReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.buf == nil || r.buf.Len() == 0 {
		if len(r.chunks) == 0 {
			return 0, io.EOF
		}
		b, err := r.v.readChunk(r.chunks[0])
		if err != nil {
			return 0, err
		}
		r.chunks = r.chunks[1:]
		r.buf = bytes.NewReader(b)
	}
	return r.buf.Read(p)
}
func (v *Vault) Browse(ctx context.Context, id string, limit int64) ([]ArchiveEntry, error) {
	out := []ArchiveEntry{}
	err := v.walkArchive(ctx, id, limit, func(e ArchiveEntry, _ io.Reader) error { out = append(out, e); return nil })
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RecoverFile writes exactly one regular member to an exclusive operator-selected file,
// never interpreting archive paths as filesystem destinations.
func (v *Vault) RecoverFile(ctx context.Context, id, member, target string, limit int64) error {
	if n, e := archiveName(member); e != nil || n != member {
		return ErrIntegrity
	}
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return ErrIntegrity
	}
	dir := filepath.Dir(target)
	if err := privateDir(dir); err != nil {
		return err
	}
	rel, err := filepath.Rel(v.root, dir)
	if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return ErrIntegrity
	}
	f, err := os.CreateTemp(dir, ".recover-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	found := false
	err = v.walkArchive(ctx, id, limit, func(e ArchiveEntry, r io.Reader) error {
		if e.Path != member {
			return nil
		}
		if e.Directory {
			return ErrIntegrity
		}
		found = true
		n, err := io.Copy(f, r)
		if err != nil || n != e.Size {
			return ErrIntegrity
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		return errors.New("regular archive member not found")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(f.Name(), target); errors.Is(err, os.ErrExist) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	return syncDir(dir)
}

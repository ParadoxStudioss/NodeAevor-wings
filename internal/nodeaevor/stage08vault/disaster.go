package stage08vault

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// DRInput is an operator-reviewed, already quiesced/exported private file, not a live database directory.
// A separately stored key and application-consistent database dump are mandatory for genuine recovery.
type DRInput struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func drRole(role string) bool {
	if role == "database.sql" || role == "panel.env" {
		return true
	}
	if !strings.HasPrefix(role, "panel-config/") {
		return false
	}
	_, err := archiveName(role)
	return err == nil
}

// CaptureDisasterRecovery encrypts a bounded, explicitly reviewed DB/config set without a plaintext archive on disk.
// Each file's external checksum is verified while reading; an error aborts manifest publication.
func (v *Vault) CaptureDisasterRecovery(ctx context.Context, id, parent string, inputs []DRInput, forbiddenKey string) (CaptureResult, error) {
	if len(inputs) < 2 || len(inputs) > 32 {
		return CaptureResult{}, ErrIntegrity
	}
	inputs = append([]DRInput(nil), inputs...)
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].Role < inputs[j].Role })
	seen := map[string]bool{}
	paths := map[string]bool{}
	for _, in := range inputs {
		if !drRole(in.Role) || seen[in.Role] || paths[in.Path] || !safeHash.MatchString(in.SHA256) || !filepath.IsAbs(in.Path) || filepath.Clean(in.Path) != in.Path || in.Path == forbiddenKey {
			return CaptureResult{}, ErrIntegrity
		}
		rel, e := filepath.Rel(v.root, in.Path)
		if e != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return CaptureResult{}, ErrIntegrity
		}
		for role := range seen {
			if strings.HasPrefix(in.Role, role+"/") || strings.HasPrefix(role, in.Role+"/") {
				return CaptureResult{}, ErrIntegrity
			}
		}
		seen[in.Role] = true
		paths[in.Path] = true
	}
	if !seen["database.sql"] || !seen["panel.env"] {
		return CaptureResult{}, ErrIntegrity
	}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := v.writeDR(ctx, writer, inputs, forbiddenKey)
		_ = writer.CloseWithError(err)
		done <- err
	}()
	result, err := v.capture(ctx, id, parent, true, "", reader)
	_ = reader.Close()
	writeErr := <-done
	if err != nil {
		return CaptureResult{}, err
	}
	if writeErr != nil {
		return CaptureResult{}, writeErr
	}
	return result, nil
}
func (v *Vault) writeDR(ctx context.Context, out io.Writer, inputs []DRInput, forbiddenKey string) error {
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	remaining := v.maxBytes
	for _, in := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		resolved, err := filepath.EvalSymlinks(in.Path)
		if err != nil || resolved != in.Path {
			return ErrIntegrity
		}
		f, err := openRegular(in.Path)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		if err != nil || st.Size() <= 0 || st.Size() > remaining || st.Mode().Perm()&0077 != 0 {
			f.Close()
			return ErrIntegrity
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) {
			f.Close()
			return ErrIntegrity
		}
		if keyInfo, e := os.Stat(forbiddenKey); e == nil && os.SameFile(st, keyInfo) {
			f.Close()
			return ErrIntegrity
		}
		remaining -= st.Size()
		if err = tw.WriteHeader(&tar.Header{Name: in.Role, Typeflag: tar.TypeReg, Mode: 0600, Size: st.Size(), Format: tar.FormatPAX}); err != nil {
			f.Close()
			return err
		}
		hash := sha256.New()
		n, err := io.CopyN(io.MultiWriter(tw, hash), &archiveContextReader{ctx: ctx, r: f}, st.Size())
		extra := make([]byte, 1)
		nr, extraErr := f.Read(extra)
		f.Close()
		if err != nil || n != st.Size() || nr != 0 || extraErr != io.EOF || hex.EncodeToString(hash.Sum(nil)) != in.SHA256 {
			return ErrIntegrity
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

type TreeReceipt struct {
	Artifact      string `json:"artifact"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Files         int    `json:"files"`
	Bytes         int64  `json:"bytes"`
	Complete      bool   `json:"complete"`
}

// RestoreTree extracts into a NEW private recovery directory, never an existing or running server.
// A receipt is published only after authenticated extraction and independent read-back of each file.
// A crash can leave an unmarked directory; it may not be reused or promoted to a live server.
func (v *Vault) RestoreTree(ctx context.Context, id, target string, limit int64) (TreeReceipt, error) {
	var result TreeReceipt
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || privateDir(filepath.Dir(target)) != nil {
		return result, ErrIntegrity
	}
	rel, err := filepath.Rel(v.root, target)
	if err != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return result, ErrIntegrity
	}
	m, err := v.Verify(ctx, id)
	if err != nil {
		return result, err
	}
	if err = os.Mkdir(target, 0700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return result, ErrConflict
		}
		return result, err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(target)
		}
	}()
	data := filepath.Join(target, "data")
	if err = os.Mkdir(data, 0700); err != nil {
		return result, err
	}
	result = TreeReceipt{Artifact: id, ArchiveSHA256: m.SHA256}
	expected := map[string]string{}
	err = v.walkArchiveMode(ctx, id, limit, true, m.SHA256, func(e ArchiveEntry, r io.Reader) error {
		path := filepath.Join(data, filepath.FromSlash(e.Path))
		rel, err := filepath.Rel(data, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return ErrIntegrity
		}
		if e.Directory {
			return os.MkdirAll(path, 0700)
		}
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, h), r)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil || n != e.Size {
			return ErrIntegrity
		}
		expected[path] = hex.EncodeToString(h.Sum(nil))
		result.Files++
		result.Bytes += n
		return nil
	})
	if err != nil {
		return TreeReceipt{}, err
	}
	// Independently read the resulting tree, including checking every expected file and directory.
	checked := 0
	err = filepath.WalkDir(data, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return syncDir(path)
		}
		want, ok := expected[path]
		if !ok {
			return ErrIntegrity
		}
		f, e := openRegular(path)
		if e != nil {
			return e
		}
		h := sha256.New()
		_, e = io.Copy(h, &archiveContextReader{ctx: ctx, r: f})
		f.Close()
		if e != nil || hex.EncodeToString(h.Sum(nil)) != want {
			return ErrIntegrity
		}
		checked++
		return nil
	})
	if err != nil || checked != result.Files {
		return TreeReceipt{}, ErrIntegrity
	}
	result.Complete = true
	raw, err := json.Marshal(result)
	if err != nil {
		return TreeReceipt{}, err
	}
	if err = publish(filepath.Join(target, "receipt.json"), raw); err != nil {
		return TreeReceipt{}, err
	}
	if err = syncDir(target); err != nil {
		return TreeReceipt{}, err
	}
	if err = syncDir(filepath.Dir(target)); err != nil {
		return TreeReceipt{}, err
	}
	complete = true
	return result, nil
}

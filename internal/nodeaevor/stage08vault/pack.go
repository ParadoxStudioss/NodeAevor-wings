package stage08vault

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type PackReceipt struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Pack emits only encrypted, authenticated blobs, never the vault key or plaintext archive.
// A portable pack includes the complete parent chain and all unique referenced chunks.
func (v *Vault) Pack(ctx context.Context, id, target string) (PackReceipt, error) {
	var receipt PackReceipt
	dir := filepath.Dir(target)
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || privateDir(dir) != nil {
		return receipt, errors.New("invalid private pack directory")
	}
	rel, err := filepath.Rel(v.root, dir)
	if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return receipt, errors.New("pack must be outside vault")
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return receipt, err
	}
	defer unlock()
	chain, err := v.chain(id)
	if err != nil {
		return receipt, err
	}
	chunks := map[string]bool{}
	for _, m := range chain {
		if err = v.verify(ctx, m, nil); err != nil {
			return receipt, err
		}
		for _, c := range m.Chunks {
			chunks[c.ID] = true
		}
	}
	if len(chunks)+len(chain) > maxEntries {
		return receipt, ErrQuota
	}
	files := make([]string, 0, len(chunks)+len(chain))
	for _, m := range chain {
		files = append(files, "manifests/"+m.ID)
	}
	for c := range chunks {
		files = append(files, "chunks/"+c)
	}
	sort.Strings(files)
	f, err := os.CreateTemp(dir, ".pack-")
	if err != nil {
		return receipt, err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	hash := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(f, hash))
	for _, path := range files {
		if err = ctx.Err(); err != nil {
			return receipt, err
		}
		limit := int64(chunkSize + 64)
		if strings.HasPrefix(path, "manifests/") {
			limit = maxManifest + 64
		}
		raw, err := v.readBounded(filepath.Join(v.root, path), limit)
		if err != nil {
			return receipt, err
		}
		if err = tw.WriteHeader(&tar.Header{Name: path, Mode: 0400, Size: int64(len(raw)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			return receipt, err
		}
		if _, err = tw.Write(raw); err != nil {
			return receipt, err
		}
	}
	if err = tw.Close(); err != nil {
		return receipt, err
	}
	if err = f.Sync(); err != nil {
		return receipt, err
	}
	st, err := f.Stat()
	if err != nil {
		return receipt, err
	}
	receipt = PackReceipt{st.Size(), hex.EncodeToString(hash.Sum(nil))}
	if err = f.Chmod(0400); err != nil {
		return receipt, err
	}
	if err = f.Close(); err != nil {
		return receipt, err
	}
	if err = os.Link(name, target); errors.Is(err, os.ErrExist) {
		return PackReceipt{}, ErrConflict
	} else if err != nil {
		return PackReceipt{}, err
	}
	return receipt, syncDir(dir)
}

// ImportPack verifies a replica in isolated private staging, then imports only authenticated
// immutable blobs. It rejects unrelated/extra entries, path traversal and conflicting artifact IDs.
// Partial publication after a local crash can only leave valid parent manifests or orphaned chunks.
func (v *Vault) ImportPack(ctx context.Context, id string, r io.Reader, expectedSize int64, expectedSHA string) error {
	if !safeID.MatchString(id) || r == nil || expectedSize <= 0 || !safeHash.MatchString(expectedSHA) || expectedSize > v.quota {
		return ErrIntegrity
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	stage, err := os.MkdirTemp(v.root, ".import-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	temp, err := Open(stage, v.key[:], v.maxBytes, v.quota)
	if err != nil {
		return err
	}
	hash := sha256.New()
	lr := &io.LimitedReader{R: r, N: expectedSize + 1}
	tr := tar.NewReader(io.TeeReader(lr, hash))
	seen := map[string]bool{}
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		parts := strings.Split(header.Name, "/")
		if len(parts) != 2 || header.Typeflag != tar.TypeReg || header.Size <= 0 || seen[header.Name] || len(seen) >= maxEntries {
			return ErrIntegrity
		}
		limit := int64(chunkSize + 64)
		switch parts[0] {
		case "chunks":
			if !safeHash.MatchString(parts[1]) {
				return ErrIntegrity
			}
		case "manifests":
			limit = maxManifest + 64
			if !safeID.MatchString(parts[1]) {
				return ErrIntegrity
			}
		default:
			return ErrIntegrity
		}
		if header.Size > limit {
			return ErrIntegrity
		}
		raw, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil || int64(len(raw)) != header.Size {
			return ErrIntegrity
		}
		if err = publish(filepath.Join(stage, parts[0], parts[1]), raw); err != nil {
			return err
		}
		seen[header.Name] = true
	}
	// Consume trailing bytes and verify the externally supplied whole-pack digest, including TAR end padding.
	if _, err = io.Copy(hash, lr); err != nil {
		return err
	}
	if lr.N != 1 || hex.EncodeToString(hash.Sum(nil)) != expectedSHA {
		return ErrIntegrity
	}
	chain, err := temp.chain(id)
	if err != nil {
		return err
	}
	required := map[string]bool{}
	for _, m := range chain {
		if err = temp.verify(ctx, m, nil); err != nil {
			return err
		}
		required["manifests/"+m.ID] = true
		for _, c := range m.Chunks {
			required["chunks/"+c.ID] = true
		}
	}
	if len(required) != len(seen) {
		return ErrIntegrity
	}
	for path := range required {
		if !seen[path] {
			return ErrIntegrity
		}
	}
	usage, err := v.usage()
	if err != nil {
		return err
	}
	var newFiles []string
	for path := range required {
		dest := filepath.Join(v.root, path)
		limit := int64(chunkSize + 64)
		if strings.HasPrefix(path, "manifests/") {
			limit = maxManifest + 64
		}
		raw, err := temp.readBounded(filepath.Join(stage, path), limit)
		if err != nil {
			return err
		}
		if _, err = os.Lstat(dest); err == nil {
			if strings.HasPrefix(path, "manifests/") {
				artifact := strings.TrimPrefix(path, "manifests/")
				old, e := v.readManifest(artifact)
				if e != nil {
					return e
				}
				fresh, e := temp.readManifest(artifact)
				if e != nil {
					return e
				}
				if old.SHA256 != fresh.SHA256 || old.Parent != fresh.Parent || old.Locked != fresh.Locked || old.Created != fresh.Created {
					return ErrConflict
				}
			} else {
				chunk := strings.TrimPrefix(path, "chunks/")
				plain, e := temp.unseal("chunk", chunk, raw)
				if e != nil {
					return e
				}
				if _, e = v.readChunk(Chunk{ID: chunk, Size: len(plain)}); e != nil {
					return e
				}
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if int64(len(raw)) > v.quota-usage {
			return ErrQuota
		}
		usage += int64(len(raw))
		newFiles = append(newFiles, path)
	}
	// Chunks first, then ancestors oldest-first, then the requested manifest. Every new manifest has all dependencies present.
	pending := map[string]bool{}
	for _, path := range newFiles {
		pending[path] = true
	}
	for _, path := range newFiles {
		if strings.HasPrefix(path, "chunks/") {
			if err = ctx.Err(); err != nil {
				return err
			}
			raw, e := temp.readBounded(filepath.Join(stage, path), chunkSize+64)
			if e != nil {
				return e
			}
			if err = publish(filepath.Join(v.root, path), raw); err != nil {
				return err
			}
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		path := "manifests/" + chain[i].ID
		if pending[path] {
			if err = ctx.Err(); err != nil {
				return err
			}
			raw, e := temp.readBounded(filepath.Join(stage, path), maxManifest+64)
			if e != nil {
				return e
			}
			if err = publish(filepath.Join(v.root, path), raw); err != nil {
				return err
			}
		}
	}
	return nil
}

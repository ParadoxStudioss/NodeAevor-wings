// Package stage08vault implements a private, authenticated, chunk-addressed archive vault.
// This is an operator-local facility for immutable completed backup archives, not an online game-server snapshotter.
package stage08vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const chunkSize = 1 << 20
const maxChunks = 8192
const maxEntries = 65536
const maxManifest = 2 << 20

var safeID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var safeHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrIntegrity = errors.New("vault integrity check failed")
var ErrQuota = errors.New("vault storage quota exceeded")
var ErrConflict = errors.New("vault artifact already exists")

type Chunk struct {
	ID   string `json:"id"`
	Size int    `json:"size"`
}
type Manifest struct {
	Version int     `json:"version"`
	ID      string  `json:"id"`
	Parent  string  `json:"parent,omitempty"`
	Created int64   `json:"created"`
	Size    int64   `json:"size"`
	SHA256  string  `json:"sha256"`
	Locked  bool    `json:"locked"`
	Chunks  []Chunk `json:"chunks"`
}
type CaptureResult struct {
	Manifest     Manifest
	NewChunks    int
	ReusedChunks int
}
type Vault struct {
	root            string
	key             [32]byte
	maxBytes, quota int64
}

// Open requires a dedicated, operator-owned 0700 root and an independent 256-bit key.
func Open(root string, key []byte, maxBytes, quota int64) (*Vault, error) {
	if len(key) != 32 || maxBytes <= 0 || maxBytes > int64(chunkSize)*maxChunks || quota <= 0 || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("invalid vault configuration")
	}
	if err := privateDir(root); err != nil {
		return nil, err
	}
	v := &Vault{root: root, maxBytes: maxBytes, quota: quota}
	copy(v.key[:], key)
	for _, name := range []string{"chunks", "manifests"} {
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := privateDir(p); err != nil {
			return nil, err
		}
	}
	return v, nil
}
func privateDir(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return errors.New("vault directory is not canonical")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errors.New("vault directory must be private")
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("vault directory owner mismatch")
	}
	return nil
}
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, ErrIntegrity
	}
	return f, nil
}
func (v *Vault) lock(ctx context.Context) (func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("vault operation cancelled")
	}
	f, err := os.OpenFile(filepath.Join(v.root, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		f.Close()
		return nil, ErrIntegrity
	}
	// Nonblocking acquisition avoids an unbounded lock wait.
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("vault is busy")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func (v *Vault) derive(domain string) []byte {
	h := hmac.New(sha256.New, v.key[:])
	h.Write([]byte("nodeaevor-vault-v1:" + domain))
	return h.Sum(nil)
}
func (v *Vault) chunkID(data []byte) string {
	h := hmac.New(sha256.New, v.derive("content-id"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func (v *Vault) aead(domain string) (cipher.AEAD, error) {
	b, err := aes.NewCipher(v.derive(domain))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
func (v *Vault) seal(domain, id string, data []byte) ([]byte, error) {
	a, err := v.aead(domain)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, data, []byte(domain+":"+id)), nil
}
func (v *Vault) unseal(domain, id string, blob []byte) ([]byte, error) {
	a, err := v.aead(domain)
	if err != nil {
		return nil, err
	}
	if len(blob) < a.NonceSize()+a.Overhead() {
		return nil, ErrIntegrity
	}
	plain, err := a.Open(nil, blob[:a.NonceSize()], blob[a.NonceSize():], []byte(domain+":"+id))
	if err != nil {
		return nil, ErrIntegrity
	}
	return plain, nil
}
func (v *Vault) readBounded(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode().Perm() != 0400 || st.Size() > limit {
		return nil, ErrIntegrity
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrIntegrity
	}
	return b, nil
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// publish is exclusive and uses same-directory staging. A failed operation may leave an orphaned sealed blob, never a partial manifest.
func publish(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(0400); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(name, path); errors.Is(err, os.ErrExist) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	return syncDir(dir)
}
func (v *Vault) entries(dir string) ([]os.DirEntry, error) {
	f, err := os.Open(filepath.Join(v.root, dir))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	e, err := f.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(e) > maxEntries {
		return nil, ErrQuota
	}
	return e, nil
}
func (v *Vault) usage() (int64, error) {
	var total int64
	for _, dir := range []string{"chunks", "manifests"} {
		e, err := v.entries(dir)
		if err != nil {
			return 0, err
		}
		for _, entry := range e {
			st, err := entry.Info()
			if err != nil || !st.Mode().IsRegular() {
				return 0, ErrIntegrity
			}
			if st.Size() < 0 || st.Size() > v.quota-total {
				return 0, ErrQuota
			}
			total += st.Size()
		}
	}
	return total, nil
}
func (v *Vault) readChunk(c Chunk) ([]byte, error) {
	if !safeHash.MatchString(c.ID) || c.Size <= 0 || c.Size > chunkSize {
		return nil, ErrIntegrity
	}
	blob, err := v.readBounded(filepath.Join(v.root, "chunks", c.ID), chunkSize+64)
	if err != nil {
		return nil, err
	}
	data, err := v.unseal("chunk", c.ID, blob)
	if err != nil || len(data) != c.Size || !hmac.Equal([]byte(v.chunkID(data)), []byte(c.ID)) {
		return nil, ErrIntegrity
	}
	return data, nil
}
func (v *Vault) readManifest(id string) (Manifest, error) {
	var m Manifest
	if !safeID.MatchString(id) {
		return m, ErrIntegrity
	}
	blob, err := v.readBounded(filepath.Join(v.root, "manifests", id), maxManifest+64)
	if err != nil {
		return m, err
	}
	data, err := v.unseal("manifest", id, blob)
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(data, &m); err != nil {
		return m, ErrIntegrity
	}
	if m.Version != 1 || m.ID != id || m.Created < 0 || m.Size <= 0 || m.Size > v.maxBytes || !safeHash.MatchString(m.SHA256) || len(m.Chunks) == 0 || len(m.Chunks) > maxChunks || m.Parent == id || (m.Parent != "" && !safeID.MatchString(m.Parent)) {
		return m, ErrIntegrity
	}
	var n int64
	for i, c := range m.Chunks {
		if !safeHash.MatchString(c.ID) || c.Size <= 0 || c.Size > chunkSize || (i < len(m.Chunks)-1 && c.Size != chunkSize) {
			return m, ErrIntegrity
		}
		n += int64(c.Size)
	}
	if n != m.Size {
		return m, ErrIntegrity
	}
	return m, nil
}
func (v *Vault) chain(id string) ([]Manifest, error) {
	if !safeID.MatchString(id) {
		return nil, ErrIntegrity
	}
	var chain []Manifest
	seen := map[string]bool{}
	for id != "" {
		if seen[id] || len(chain) >= 256 {
			return nil, ErrIntegrity
		}
		seen[id] = true
		m, err := v.readManifest(id)
		if err != nil {
			return nil, err
		}
		chain = append(chain, m)
		id = m.Parent
	}
	return chain, nil
}
func (v *Vault) verify(ctx context.Context, m Manifest, w io.Writer) error {
	h := sha256.New()
	for _, c := range m.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := v.readChunk(c)
		if err != nil {
			return err
		}
		h.Write(data)
		if w != nil {
			if n, err := w.Write(data); err != nil {
				return err
			} else if n != len(data) {
				return io.ErrShortWrite
			}
		}
	}
	if !hmac.Equal([]byte(hex.EncodeToString(h.Sum(nil))), []byte(m.SHA256)) {
		return ErrIntegrity
	}
	return nil
}

// Capture streams a completed archive into encrypted chunks. A parent records an explicit incremental lineage;
// unchanged chunks are verified before reuse. No mutable game directory is traversed.
func (v *Vault) Capture(ctx context.Context, id, parent string, locked bool, expectedSHA string, r io.Reader) (CaptureResult, error) {
	if !safeHash.MatchString(expectedSHA) {
		return CaptureResult{}, ErrIntegrity
	}
	return v.capture(ctx, id, parent, locked, expectedSHA, r)
}

// capture accepts an omitted external digest only for internally generated streams
// whose inputs have already been independently authenticated by CaptureDisasterRecovery.
func (v *Vault) capture(ctx context.Context, id, parent string, locked bool, expectedSHA string, r io.Reader) (CaptureResult, error) {
	var out CaptureResult
	if !safeID.MatchString(id) || id == parent || (parent != "" && !safeID.MatchString(parent)) || (expectedSHA != "" && !safeHash.MatchString(expectedSHA)) || r == nil {
		return out, errors.New("invalid archive identity")
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return out, err
	}
	defer unlock()
	if _, err = os.Lstat(filepath.Join(v.root, "manifests", id)); err == nil {
		return out, ErrConflict
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	if parent != "" {
		chain, err := v.chain(parent)
		if err != nil {
			return out, err
		}
		for _, p := range chain {
			if err = v.verify(ctx, p, nil); err != nil {
				return out, err
			}
		}
	}
	usage, err := v.usage()
	if err != nil {
		return out, err
	}
	m := Manifest{Version: 1, ID: id, Parent: parent, Created: time.Now().Unix(), Locked: locked}
	h := sha256.New()
	buf := make([]byte, chunkSize)
	for {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		n, readErr := io.ReadFull(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return out, readErr
		}
		if n == 0 {
			break
		}
		if int64(n) > v.maxBytes-m.Size || len(m.Chunks) >= maxChunks {
			return out, ErrQuota
		}
		data := buf[:n]
		h.Write(data)
		c := Chunk{ID: v.chunkID(data), Size: n}
		path := filepath.Join(v.root, "chunks", c.ID)
		if _, err = os.Lstat(path); err == nil {
			if _, err = v.readChunk(c); err != nil {
				return out, err
			}
			out.ReusedChunks++
		} else if errors.Is(err, os.ErrNotExist) {
			blob, err := v.seal("chunk", c.ID, data)
			if err != nil {
				return out, err
			}
			if int64(len(blob)) > v.quota-usage {
				return out, ErrQuota
			}
			if err = publish(path, blob); err != nil {
				return out, err
			}
			usage += int64(len(blob))
			out.NewChunks++
		} else {
			return out, err
		}
		m.Size += int64(n)
		m.Chunks = append(m.Chunks, c)
		if readErr != nil {
			break
		}
	}
	if m.Size == 0 {
		return out, errors.New("empty archive")
	}
	m.SHA256 = hex.EncodeToString(h.Sum(nil))
	if expectedSHA != "" && !hmac.Equal([]byte(m.SHA256), []byte(expectedSHA)) {
		return out, ErrIntegrity
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > maxManifest {
		return out, ErrQuota
	}
	blob, err := v.seal("manifest", id, raw)
	if err != nil {
		return out, err
	}
	if int64(len(blob)) > v.quota-usage {
		return out, ErrQuota
	}
	if err = v.verify(ctx, m, nil); err != nil {
		return out, err
	}
	if err = publish(filepath.Join(v.root, "manifests", id), blob); err != nil {
		return out, err
	}
	out.Manifest = m
	return out, nil
}

// Verify authenticates the lineage and every referenced chunk without writing or exposing plaintext.
func (v *Vault) Verify(ctx context.Context, id string) (Manifest, error) {
	unlock, err := v.lock(ctx)
	if err != nil {
		return Manifest{}, err
	}
	defer unlock()
	chain, err := v.chain(id)
	if err != nil {
		return Manifest{}, err
	}
	for _, m := range chain {
		if err = v.verify(ctx, m, nil); err != nil {
			return Manifest{}, err
		}
	}
	return chain[0], nil
}

// Export writes a separately verified archive into a private, operator-chosen output directory, never a live server path.
func (v *Vault) Export(ctx context.Context, id, target string) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || filepath.Dir(target) == v.root {
		return errors.New("invalid export target")
	}
	dir := filepath.Dir(target)
	if err := privateDir(dir); err != nil {
		return err
	}
	rel, err := filepath.Rel(v.root, dir)
	if err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return errors.New("export target must be outside vault")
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
	for _, m := range chain[1:] {
		if err = v.verify(ctx, m, nil); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".export-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err = v.verify(ctx, chain[0], f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(name, target); errors.Is(err, os.ErrExist) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	return syncDir(dir)
}

// RetentionPlan returns only unlocked leaf manifests older than the newest keep count. Ancestors are never selected.
// Candidates are advisory; DeleteRetained rechecks eligibility under the vault lock.
func (v *Vault) RetentionPlan(ctx context.Context, keep int) ([]string, error) {
	if keep < 1 || keep > maxEntries {
		return nil, errors.New("invalid retention count")
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return v.retentionPlanLocked(keep)
}

func (v *Vault) retentionPlanLocked(keep int) ([]string, error) {
	entries, err := v.entries("manifests")
	if err != nil {
		return nil, err
	}
	var manifests []Manifest
	parents := map[string]bool{}
	for _, e := range entries {
		if !safeID.MatchString(e.Name()) {
			return nil, fmt.Errorf("unrecognized manifest entry")
		}
		m, err := v.readManifest(e.Name())
		if err != nil {
			return nil, err
		}
		manifests = append(manifests, m)
		parents[m.Parent] = true
	}
	sort.Slice(manifests, func(i, j int) bool {
		if manifests[i].Created == manifests[j].Created {
			return manifests[i].ID > manifests[j].ID
		}
		return manifests[i].Created > manifests[j].Created
	})
	var result []string
	for i, m := range manifests {
		if i >= keep && !m.Locked && !parents[m.ID] {
			result = append(result, m.ID)
		}
	}
	return result, nil
}

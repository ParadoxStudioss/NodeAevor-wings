package stage08vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // compatibility with upstream archive checksum; vault also verifies SHA-256
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CaptureCompletedLocal uses an operator-provisioned per-server vault. The source
// is an already completed stock local archive; upstream SHA1 and length are
// checked before deriving the independent SHA256 used for encrypted capture.
// A different per-server key prevents cross-tenant chunk correlation.
func CaptureCompletedLocal(ctx context.Context, root, keyPath, server, backup, source, upstreamSHA string, size, maxBytes, quota int64) (CaptureResult, error) {
	if !uuidPattern.MatchString(server) || !uuidPattern.MatchString(backup) || !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsAbs(keyPath) || filepath.Clean(keyPath) != keyPath || size <= 0 || size > maxBytes {
		return CaptureResult{}, ErrIntegrity
	}
	if err := privateDir(root); err != nil {
		return CaptureResult{}, err
	}
	rel, err := filepath.Rel(root, keyPath)
	if err != nil || len(rel) < 3 || rel[:3] != "../" {
		return CaptureResult{}, errors.New("vault key must be outside vault")
	}
	resolved, err := filepath.EvalSymlinks(keyPath)
	if err != nil || resolved != keyPath {
		return CaptureResult{}, ErrIntegrity
	}
	keyFile, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return CaptureResult{}, err
	}
	defer keyFile.Close()
	st, err := keyFile.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != 32 {
		return CaptureResult{}, ErrIntegrity
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return CaptureResult{}, ErrIntegrity
	}
	key, err := io.ReadAll(io.LimitReader(keyFile, 33))
	if err != nil || len(key) != 32 {
		return CaptureResult{}, ErrIntegrity
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("nodeaevor-automatic-vault-v1:" + server))
	derived := mac.Sum(nil)
	for i := range key {
		key[i] = 0
	}
	defer func() {
		for i := range derived {
			derived[i] = 0
		}
	}()
	serverRoot := filepath.Join(root, server)
	if err = os.Mkdir(serverRoot, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return CaptureResult{}, err
	}
	v, err := Open(serverRoot, derived, maxBytes, quota)
	if err != nil {
		return CaptureResult{}, err
	}
	f, err := openRegular(source)
	if err != nil {
		return CaptureResult{}, err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil || st.Size() != size {
		return CaptureResult{}, ErrIntegrity
	}
	legacy := sha1.New()
	strong := sha256.New()
	reader := &archiveContextReader{ctx: ctx, r: f}
	n, err := io.Copy(io.MultiWriter(legacy, strong), io.LimitReader(reader, size+1))
	if err != nil || n != size || !hmac.Equal([]byte(hex.EncodeToString(legacy.Sum(nil))), []byte(upstreamSHA)) {
		return CaptureResult{}, ErrIntegrity
	}
	digest := hex.EncodeToString(strong.Sum(nil))
	id := "backup-" + backup
	if existing, err := v.Verify(ctx, id); err == nil {
		if existing.SHA256 != digest || existing.Size != size {
			return CaptureResult{}, ErrConflict
		}
		return CaptureResult{Manifest: existing}, nil
	}
	if _, err = f.Seek(0, 0); err != nil {
		return CaptureResult{}, err
	}
	// Preserve every automatically captured manifest as locked. Stock Wings has
	// no authoritative Panel lock flag in this callback. Retention must not infer it.
	return v.Capture(ctx, id, "", true, digest, reader)
}

type archiveContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *archiveContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

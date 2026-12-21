package stage08vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// DeleteRetained removes one explicitly reviewed unlocked leaf. Shared chunks and
// all surviving ancestry are preserved. A crash can leave only harmless orphan blobs.
func (v *Vault) DeleteRetained(ctx context.Context, keep int, id, expectedSHA string) error {
	if keep < 1 || keep > maxEntries || !safeID.MatchString(id) || !safeHash.MatchString(expectedSHA) {
		return ErrIntegrity
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return v.deleteRetainedLocked(ctx, keep, id, expectedSHA)
}

// SweepRetention is intended for an explicitly configured operator timer. It
// never unlocks a manifest, never promotes ancestors into the initial candidate
// set, and verifies all retained archives before deleting anything. On a partial
// failure the returned IDs describe only completed deletions; stop and inspect.
func (v *Vault) SweepRetention(ctx context.Context, keep, limit int) ([]string, error) {
	if keep < 1 || keep > maxEntries || limit < 1 || limit > 32 {
		return nil, ErrIntegrity
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	candidates, err := v.retentionPlanLocked(keep)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return []string{}, nil
	}
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	entries, err := v.entries("manifests")
	if err != nil {
		return nil, err
	}
	// Verify every archive before applying a destructive policy. A broken or
	// unreadable retained archive must not cause another copy to be removed.
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m, err := v.readManifest(e.Name())
		if err != nil {
			return nil, err
		}
		if err = v.verify(ctx, m, nil); err != nil {
			return nil, err
		}
	}
	deleted := []string{}
	for _, id := range candidates {
		m, err := v.readManifest(id)
		if err != nil {
			return deleted, err
		}
		if err = v.deleteRetainedLocked(ctx, keep, id, m.SHA256); err != nil {
			return deleted, err
		}
		deleted = append(deleted, id)
	}
	return deleted, nil
}

func (v *Vault) deleteRetainedLocked(ctx context.Context, keep int, id, expectedSHA string) error {
	candidates, err := v.retentionPlanLocked(keep)
	if err != nil {
		return err
	}
	eligible := false
	for _, c := range candidates {
		if c == id {
			eligible = true
		}
	}
	if !eligible {
		return errors.New("artifact no longer eligible for retention")
	}
	m, err := v.readManifest(id)
	if err != nil || m.SHA256 != expectedSHA {
		return ErrIntegrity
	}
	if err = v.verify(ctx, m, nil); err != nil {
		return err
	}
	entries, err := v.entries("manifests")
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, e := range entries {
		if e.Name() == id {
			continue
		}
		chain, err := v.chain(e.Name())
		if err != nil {
			return err
		}
		for _, a := range chain {
			for _, c := range a.Chunks {
				used[c.ID] = true
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Join(v.root, "manifests")
	if err = os.Remove(filepath.Join(dir, id)); err != nil {
		return err
	}
	if err = syncDir(dir); err != nil {
		return err
	}
	chunks := filepath.Join(v.root, "chunks")
	for _, c := range m.Chunks {
		if !used[c.ID] {
			if err = os.Remove(filepath.Join(chunks, c.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return syncDir(chunks)
}

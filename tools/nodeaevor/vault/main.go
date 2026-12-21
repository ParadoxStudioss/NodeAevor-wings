// Operator-only vault command. No client-facing paths, live game files, or key bytes on command lines.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage08replication"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage08sftp"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage08vault"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Vault operation failed:", err)
		os.Exit(1)
	}
}
func keyFile(path, root string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("key file must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, errors.New("invalid key path")
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, errors.New("key must be stored outside the vault")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("key unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != 32 {
		return nil, errors.New("key must be a 32-byte private 0600 regular file")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("key owner mismatch")
	}
	return io.ReadAll(io.LimitReader(f, 33))
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("use capture, verify, export, pack, import-pack, replicate, browse, recover-file, restore-tree, capture-dr, retention-plan, retention-delete or retention-sweep")
	}
	action := os.Args[1]
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	root := fs.String("root", "", "dedicated private vault directory")
	keyPath := fs.String("key-file", "", "private 32-byte key outside vault")
	server := fs.String("automatic-server", "", "derive a key for this automatic server vault UUID using the master key")
	max := fs.Int64("max-bytes", 1<<30, "maximum archive size")
	quota := fs.Int64("quota-bytes", 4<<30, "maximum sealed storage bytes")
	id := fs.String("id", "", "artifact id")
	parent := fs.String("parent", "", "incremental parent artifact id")
	source := fs.String("source", "", "completed archive file")
	hash := fs.String("sha256", "", "independently obtained lowercase SHA-256")
	target := fs.String("target", "", "exclusive export file in private directory")
	packSize := fs.Int64("pack-size", 0, "trusted sealed pack size")
	destinations := fs.String("destinations", "", "private operator-owned JSON destination configuration")
	locked := fs.Bool("locked", false, "exclude from retention plans")
	drSpec := fs.String("dr-spec", "", "operator-owned 0600 JSON list of reviewed DB and Panel config exports")
	member := fs.String("member", "", "exact regular archive member")
	expanded := fs.Int64("expanded-limit", 4<<30, "maximum expanded archive bytes")
	keep := fs.Int("keep", 5, "number of most recent manifests to retain")
	sweepLimit := fs.Int("sweep-limit", 8, "maximum retention deletions per run (1–32)")
	applyRetention := fs.Bool("apply-retention", false, "explicitly authorize automatic deletion of eligible unlocked manifests")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	key, err := keyFile(*keyPath, *root)
	if err != nil {
		return err
	}
	if *server != "" {
		if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(*server) || filepath.Base(*root) != *server {
			for i := range key {
				key[i] = 0
			}
			return errors.New("automatic server UUID must match the vault directory")
		}
		rel, e := filepath.Rel(filepath.Dir(*root), *keyPath)
		if e != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			for i := range key {
				key[i] = 0
			}
			return errors.New("automatic master key must be outside the parent vault")
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("nodeaevor-automatic-vault-v1:" + *server))
		derived := mac.Sum(nil)
		for i := range key {
			key[i] = 0
		}
		key = derived
	}
	v, err := stage08vault.Open(*root, key, *max, *quota)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	enc := json.NewEncoder(os.Stdout)
	switch action {
	case "capture":
		f, err := os.OpenFile(*source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return errors.New("archive unavailable")
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > *max {
			return errors.New("archive is not a bounded regular file")
		}
		result, err := v.Capture(ctx, *id, *parent, *locked, *hash, f)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"id": result.Manifest.ID, "sha256": result.Manifest.SHA256, "bytes": result.Manifest.Size, "new_chunks": result.NewChunks, "reused_chunks": result.ReusedChunks})
	case "verify":
		m, err := v.Verify(ctx, *id)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"id": m.ID, "sha256": m.SHA256, "bytes": m.Size, "locked": m.Locked, "parent": m.Parent, "verified": true})
	case "export":
		if err := v.Export(ctx, *id, *target); err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"id": *id, "exported": true})
	case "pack":
		receipt, err := v.Pack(ctx, *id, *target)
		if err != nil {
			return err
		}
		return enc.Encode(receipt)
	case "import-pack":
		f, err := os.OpenFile(*source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return errors.New("pack unavailable")
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() != *packSize {
			return errors.New("pack size mismatch")
		}
		if err = v.ImportPack(ctx, *id, f, *packSize, *hash); err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"id": *id, "imported": true})
	case "replicate":
		ds, err := readDestinations(*destinations, *root)
		if err != nil {
			return err
		}
		receipt, err := v.Pack(ctx, *id, *target)
		if err != nil {
			return err
		}
		digest, err := hex.DecodeString(receipt.SHA256)
		if err != nil || len(digest) != 32 {
			return errors.New("invalid pack digest")
		}
		m := stage08replication.Manifest{ArtifactID: *id, Size: receipt.Size}
		copy(m.SHA256[:], digest)
		receipts, err := stage08replication.Replicate(ctx, m, *quota, packSource{*target}, ds)
		if err != nil {
			return err
		}
		if err = enc.Encode(map[string]interface{}{"pack": receipt, "replicas": receipts}); err != nil {
			return err
		}
		for _, r := range receipts {
			if r.State != stage08replication.StateVerified && r.State != stage08replication.StateAlreadyVerified {
				return errors.New("one or more destinations require attention; sealed pack retained")
			}
		}
		return nil
	case "browse":
		entries, err := v.Browse(ctx, *id, *expanded)
		if err != nil {
			return err
		}
		return enc.Encode(entries)
	case "recover-file":
		if err := v.RecoverFile(ctx, *id, *member, *target, *expanded); err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"recovered": true})
	case "restore-tree":
		receipt, err := v.RestoreTree(ctx, *id, *target, *expanded)
		if err != nil {
			return err
		}
		return enc.Encode(receipt)
	case "capture-dr":
		if !filepath.IsAbs(*drSpec) || filepath.Clean(*drSpec) != *drSpec {
			return errors.New("DR specification must be absolute")
		}
		resolved, err := filepath.EvalSymlinks(*drSpec)
		if err != nil || resolved != *drSpec {
			return errors.New("invalid DR specification")
		}
		f, err := os.OpenFile(*drSpec, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 65536 {
			return errors.New("DR specification must be private and bounded")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) {
			return errors.New("DR specification owner mismatch")
		}
		raw, err := io.ReadAll(io.LimitReader(f, 65537))
		if err != nil || len(raw) > 65536 {
			return errors.New("DR specification unavailable")
		}
		var inputs []stage08vault.DRInput
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&inputs); err != nil {
			return errors.New("invalid DR specification")
		}
		var extra interface{}
		if decoder.Decode(&extra) != io.EOF {
			return errors.New("invalid DR specification trailer")
		}
		result, err := v.CaptureDisasterRecovery(ctx, *id, *parent, inputs, *keyPath)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"id": result.Manifest.ID, "sha256": result.Manifest.SHA256, "bytes": result.Manifest.Size, "locked": true})
	case "retention-delete":
		if err := v.DeleteRetained(ctx, *keep, *id, *hash); err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"deleted": true, "id": *id})
	case "retention-sweep":
		if !*applyRetention {
			return errors.New("retention sweep requires explicit -apply-retention")
		}
		ids, err := v.SweepRetention(ctx, *keep, *sweepLimit)
		if outputErr := enc.Encode(map[string]interface{}{"deleted": ids, "complete": err == nil}); outputErr != nil {
			return outputErr
		}
		return err
	case "retention-plan":
		ids, err := v.RetentionPlan(ctx, *keep)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]interface{}{"candidates": ids, "deleted": 0})
	default:
		return errors.New("unknown command")
	}
}

// Only a pack just emitted and authenticated by the vault may be replicated.
type packSource struct{ path string }

func (s packSource) Open(ctx context.Context, m stage08replication.Manifest) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("pack unavailable")
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != m.Size {
		f.Close()
		return nil, errors.New("pack changed")
	}
	return f, nil
}

type destinationSpec struct {
	Type string                       `json:"type"`
	ID   string                       `json:"id"`
	Root string                       `json:"root"`
	S3   *stage08replication.S3Config `json:"s3"`
	SFTP *stage08sftp.Config          `json:"sftp"`
}

func readDestinations(path, vaultRoot string) ([]stage08replication.Destination, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid destination config path")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, errors.New("invalid destination config path")
	}
	rel, err := filepath.Rel(vaultRoot, path)
	if err != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, errors.New("destination config must be outside vault")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("destination config unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 65536 {
		return nil, errors.New("destination config must be a private bounded file")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("destination config owner mismatch")
	}
	dec := json.NewDecoder(io.LimitReader(f, 65537))
	dec.DisallowUnknownFields()
	var specs []destinationSpec
	if dec.Decode(&specs) != nil || len(specs) < 1 || len(specs) > stage08replication.MaxDestinations {
		return nil, errors.New("invalid destination config")
	}
	var extra interface{}
	if dec.Decode(&extra) != io.EOF {
		return nil, errors.New("invalid destination config")
	}
	out := make([]stage08replication.Destination, 0, len(specs))
	seen := map[string]bool{}
	for _, spec := range specs {
		var d stage08replication.Destination
		var err error
		root := spec.Root
		switch spec.Type {
		case "local":
			if spec.S3 != nil || spec.SFTP != nil {
				return nil, errors.New("invalid local destination")
			}
			d, err = stage08replication.NewLocalDestination(spec.ID, root)
		case "sftp":
			if spec.SFTP == nil || spec.S3 != nil || spec.SFTP.ID != spec.ID || spec.Root != "" {
				return nil, errors.New("invalid SFTP destination settings")
			}
			d, err = stage08sftp.New(*spec.SFTP)
			root = filepath.Dir(spec.SFTP.PrivateKeyFile)
		case "s3":
			if spec.S3 == nil || spec.SFTP != nil || root != "" || spec.S3.ID != spec.ID {
				return nil, errors.New("invalid S3 destination")
			}
			root = spec.S3.SpoolRoot
			d, err = stage08replication.NewS3Destination(*spec.S3)
		default:
			return nil, errors.New("unsupported destination type")
		}
		if err != nil {
			return nil, errors.New("invalid destination settings")
		}
		rel, err := filepath.Rel(vaultRoot, root)
		if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
			return nil, errors.New("destination must be outside vault")
		}
		if seen[d.ID()] {
			return nil, errors.New("duplicate destination")
		}
		seen[d.ID()] = true
		out = append(out, d)
	}
	return out, nil
}

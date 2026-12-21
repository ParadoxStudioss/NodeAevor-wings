package stage17lease

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Receipt struct {
	Server          string `json:"server_uuid"`
	Attempt         string `json:"attempt"`
	Plan            string `json:"plan_digest"`
	State           string `json:"state"`
	ArchiveSHA256   string `json:"archive_sha256,omitempty"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	ArchiveBytes    int64  `json:"archive_bytes,omitempty"`
	Observed        int64  `json:"observed_at"`
}

func (r Receipt) valid() bool {
	if !uuidPattern.MatchString(r.Server) || !attemptPattern.MatchString(r.Attempt) || !digestPattern.MatchString(r.Plan) || r.Observed <= 0 {
		return false
	}
	switch r.State {
	case "preparing", "aborted":
		return r.ArchiveSHA256 == "" && r.InventorySHA256 == "" && r.ArchiveBytes == 0
	case "snapshot_ready":
		return digestPattern.MatchString(r.ArchiveSHA256) && digestPattern.MatchString(r.InventorySHA256) && r.ArchiveBytes > 0
	default:
		return false
	}
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func privateDirectory(path string) error {
	if e := os.Mkdir(path, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	info, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe maintenance journal directory")
	}
	return nil
}
func directory(root, server string, create bool) (string, error) {
	if !uuidPattern.MatchString(server) || !filepath.IsAbs(root) {
		return "", errors.New("invalid journal identity")
	}
	base := filepath.Join(root, "nodeaevor-minecraft-prepare")
	dir := filepath.Join(base, server)
	for _, p := range []string{base, dir} {
		if create {
			if e := privateDirectory(p); e != nil {
				return "", e
			}
		} else {
			info, e := os.Lstat(p)
			if e != nil {
				return "", e
			}
			if !info.IsDir() || info.Mode().Perm() != 0700 {
				return "", errors.New("unsafe journal directory")
			}
		}
	}
	return dir, nil
}
func readReceipt(path string) (Receipt, error) {
	var r Receipt
	info, e := os.Lstat(path)
	if e != nil {
		return r, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 2048 {
		return r, errors.New("unsafe maintenance receipt")
	}
	f, e := os.Open(path)
	if e != nil {
		return r, e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 2049))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return r, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !r.valid() {
		return r, errors.New("invalid maintenance receipt")
	}
	return r, nil
}
func exclusiveReceipt(path string, r Receipt) error {
	if !r.valid() {
		return errors.New("invalid receipt")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".receipt-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = json.NewEncoder(f).Encode(r); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Link(f.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}

// Begin reserves an attempt before stopping the game. A failed/uncertain write
// is not permission to stop or mutate any server. Attempts cannot be replayed.
func Begin(root, server, attempt, plan string) (string, error) {
	r := Receipt{Server: server, Attempt: attempt, Plan: plan, State: "preparing", Observed: time.Now().Unix()}
	if !r.valid() {
		return "", errors.New("invalid preparation identity")
	}
	dir, e := directory(root, server, true)
	if e != nil {
		return "", e
	}
	job := filepath.Join(dir, attempt)
	if e = os.Mkdir(job, 0700); e != nil {
		return "", e
	}
	if e = syncDir(dir); e != nil {
		return "", e
	}
	if e = exclusiveReceipt(filepath.Join(dir, "active.json"), r); e != nil {
		return "", e
	}
	return job, nil
}

// Active returns os.ErrNotExist only if no active journal exists. Malformed or
// unreadable receipts block startup rather than silently granting admission.
func Active(root, server string) (Receipt, error) {
	dir, e := directory(root, server, false)
	if e != nil {
		return Receipt{}, e
	}
	r, e := readReceipt(filepath.Join(dir, "active.json"))
	if e == nil && (r.Server != server || r.State != "preparing") {
		return Receipt{}, errors.New("journal scope mismatch")
	}
	return r, e
}
func JobReceipt(root, server, attempt string) (Receipt, error) {
	if !attemptPattern.MatchString(attempt) {
		return Receipt{}, errors.New("invalid attempt")
	}
	dir, e := directory(root, server, false)
	if e != nil {
		return Receipt{}, e
	}
	job := filepath.Join(dir, attempt)
	info, e := os.Lstat(job)
	if e != nil {
		return Receipt{}, e
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return Receipt{}, errors.New("unsafe job directory")
	}
	r, e := readReceipt(filepath.Join(job, "result.json"))
	if e == nil && (r.Server != server || r.Attempt != attempt || r.State == "preparing") {
		return Receipt{}, errors.New("result scope mismatch")
	}
	return r, e
}

// Finish writes the terminal result before removing the active marker. It may
// be called only by the owner of the in-process ticket or explicit recovery.
func Finish(root string, r Receipt) error {
	if !r.valid() || r.State == "preparing" {
		return errors.New("terminal receipt required")
	}
	old, e := Active(root, r.Server)
	if e != nil {
		return e
	}
	if old.Attempt != r.Attempt || old.Plan != r.Plan || r.Observed < old.Observed {
		return errors.New("maintenance receipt mismatch")
	}
	dir, e := directory(root, r.Server, false)
	if e != nil {
		return e
	}
	job := filepath.Join(dir, r.Attempt)
	info, e := os.Lstat(job)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe job directory")
	}
	if e = exclusiveReceipt(filepath.Join(job, "result.json"), r); e != nil {
		existing, readErr := JobReceipt(root, r.Server, r.Attempt)
		if readErr != nil || existing != r {
			return e
		}
	}
	if e = os.Remove(filepath.Join(dir, "active.json")); e != nil {
		return e
	}
	return syncDir(dir)
}

// Status is read-only and scoped to a single exact attempt.
func Status(root, server, attempt string) (Receipt, error) {
	if !attemptPattern.MatchString(attempt) {
		return Receipt{}, errors.New("invalid attempt")
	}
	active, e := Active(root, server)
	if e == nil && active.Attempt == attempt {
		return active, nil
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return Receipt{}, e
	}
	return JobReceipt(root, server, attempt)
}

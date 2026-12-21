package transferguard

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var serverID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type Receipt struct {
	Attempt string `json:"attempt"`
	Side    string `json:"side"`
	State   string `json:"state"`
}

func (r Receipt) valid() bool {
	return r.Attempt != "" && ValidAttempt(r.Attempt) && (r.Side == "source" || r.Side == "target") && (r.State == "pending" || r.State == "verified" && r.Side == "target")
}
func Path(root, id string) (string, error) {
	if !serverID.MatchString(id) {
		return "", errors.New("invalid server ID")
	}
	dir := filepath.Join(root, "nodeaevor-transfer-journal")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	i, e := os.Lstat(dir)
	if e != nil {
		return "", e
	}
	if !i.IsDir() || i.Mode().Perm() != 0700 {
		return "", errors.New("unsafe transfer journal directory")
	}
	return filepath.Join(dir, id+".json"), nil
}
func Read(path string) (Receipt, error) {
	var r Receipt
	i, e := os.Lstat(path)
	if e != nil {
		return r, e
	}
	if !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() > 512 {
		return r, errors.New("unsafe transfer journal")
	}
	f, e := os.Open(path)
	if e != nil {
		return r, e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 513))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return r, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !r.valid() {
		return r, errors.New("invalid transfer receipt")
	}
	return r, nil
}
func syncDir(path string) error {
	f, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func write(path string, r Receipt, initial bool) error {
	if !r.valid() {
		return errors.New("invalid transfer receipt")
	}
	if initial && r.State != "pending" {
		return errors.New("initial receipt must be pending")
	}
	if !initial {
		old, e := Read(path)
		if e != nil {
			return e
		}
		if old.Attempt != r.Attempt || old.Side != r.Side || old.State != "pending" || r.State != "verified" {
			return errors.New("invalid transfer transition")
		}
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".transfer-")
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
	if initial {
		e = os.Link(f.Name(), path)
	} else {
		e = os.Rename(f.Name(), path)
	}
	if e != nil {
		return e
	}
	return syncDir(path)
}
func Begin(root, id, attempt, side string) error {
	p, e := Path(root, id)
	if e != nil {
		return e
	}
	return write(p, Receipt{attempt, side, "pending"}, true)
}
func Verified(root, id, attempt string) error {
	p, e := Path(root, id)
	if e != nil {
		return e
	}
	return write(p, Receipt{attempt, "target", "verified"}, false)
}

// Only the target may remove its own exact receipt after an authoritative callback.
func Acknowledge(root, id, attempt string, success bool) error {
	p, e := Path(root, id)
	if e != nil {
		return e
	}
	r, e := Read(p)
	if e != nil {
		return e
	}
	if r.Attempt != attempt || r.Side != "target" || (success && r.State != "verified") || (!success && r.State != "pending") {
		return errors.New("receipt does not match acknowledged result")
	}
	if e = os.Remove(p); e != nil {
		return e
	}
	return syncDir(p)
}

// Any unreadable receipt is a protected operation, never permission to start.
func Blocks(root, id string) bool {
	if _, e := os.Lstat(filepath.Join(root, "nodeaevor-transfer-journal")); errors.Is(e, os.ErrNotExist) {
		return false
	}
	p, e := Path(root, id)
	if e != nil {
		return true
	}
	_, e = Read(p)
	return !errors.Is(e, os.ErrNotExist)
}

// ReleaseReviewed archives an exact journal after operator attestation of an offline
// authoritative reconciliation. It never removes server data or starts a process.
func ReleaseReviewed(root, id, attempt, side, reviewDir string) error {
	p, e := Path(root, id)
	if e != nil {
		return e
	}
	r, e := Read(p)
	if e != nil {
		return e
	}
	if r.Attempt != attempt || r.Side != side {
		return errors.New("receipt differs from reviewed attempt")
	}
	if e = privateReviewDir(reviewDir); e != nil {
		return e
	}
	dest := filepath.Join(reviewDir, id+"-"+attempt+"-"+side+".json")
	if e = os.Link(p, dest); e != nil {
		return e
	}
	if e = syncDir(dest); e != nil {
		return e
	}
	if e = os.Remove(p); e != nil {
		return e
	}
	return syncDir(p)
}
func privateReviewDir(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return errors.New("review directory must be canonical")
	}
	r, e := filepath.EvalSymlinks(p)
	if e != nil || r != p {
		return errors.New("unsafe review directory")
	}
	i, e := os.Lstat(p)
	if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
		return errors.New("review directory must be private")
	}
	return nil
}

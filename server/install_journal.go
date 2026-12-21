package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// The journal lives outside customer volumes, in a daemon-private directory.
// A pending record is never interpreted as success or permission to replay a script.
type installJournal struct {
	Attempt   string `json:"attempt"`
	Reinstall bool   `json:"reinstall"`
	Outcome   string `json:"outcome"`
}

var journalServerID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func (j installJournal) valid() bool {
	return j.Attempt != "" && ValidInstallAttempt(j.Attempt) && (j.Outcome == "pending" || j.Outcome == "succeeded" || j.Outcome == "failed")
}
func journalPath(root, id string) (string, error) {
	if !journalServerID.MatchString(id) {
		return "", errors.New("invalid journal server ID")
	}
	dir := filepath.Join(root, "nodeaevor-install-journal")
	if err := os.Mkdir(dir, 0700); err == nil {
		if err = syncJournalDir(dir); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", errors.New("journal directory must be private and not a symlink")
	}
	return filepath.Join(dir, id+".json"), nil
}
func readInstallJournal(path string) (installJournal, error) {
	var j installJournal
	info, err := os.Lstat(path)
	if err != nil {
		return j, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return j, errors.New("invalid journal file")
	}
	f, err := os.Open(path)
	if err != nil {
		return j, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1025))
	d.DisallowUnknownFields()
	if err = d.Decode(&j); err != nil {
		return j, err
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF || !j.valid() {
		return j, errors.New("invalid journal record")
	}
	return j, nil
}
func syncJournalDir(path string) error {
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func writeInstallJournal(path string, j installJournal, initial bool) error {
	if !j.valid() {
		return errors.New("invalid journal record")
	}
	if !initial {
		old, e := readInstallJournal(path)
		if e != nil {
			return e
		}
		if old.Attempt != j.Attempt || old.Reinstall != j.Reinstall || old.Outcome != "pending" || j.Outcome == "pending" {
			return errors.New("invalid journal transition")
		}
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".install-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if e = json.NewEncoder(f).Encode(j); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if initial {
		e = os.Link(tmp, path)
	} else {
		e = os.Rename(tmp, path)
	}
	if e != nil {
		return e
	}
	return syncJournalDir(path)
}
func removeInstallJournal(path, attempt string) error {
	j, e := readInstallJournal(path)
	if e != nil {
		return e
	}
	if j.Attempt != attempt || j.Outcome == "pending" {
		return fmt.Errorf("journal is not terminal for this attempt")
	}
	if e = os.Remove(path); e != nil {
		return e
	}
	return syncJournalDir(path)
}

// Unknown or active installer state must never be treated as a completed attempt.
func recoveryOutcome(j installJournal, installerStopped bool) (installJournal, bool) {
	if !j.valid() || !installerStopped {
		return j, false
	}
	if j.Outcome == "pending" {
		j.Outcome = "failed"
	}
	return j, true
}

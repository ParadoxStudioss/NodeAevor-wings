package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallJournalRecovery(t *testing.T) {
	root := t.TempDir()
	id := "01234567-0123-0123-0123-0123456789ab"
	p, e := journalPath(root, id)
	if e != nil {
		t.Fatal(e)
	}
	j := installJournal{Attempt: strings.Repeat("a", 32), Reinstall: true, Outcome: "pending"}
	if e = writeInstallJournal(p, j, true); e != nil {
		t.Fatal(e)
	}
	if e = writeInstallJournal(p, j, true); e == nil {
		t.Fatal("overwrote reservation")
	}
	got, e := readInstallJournal(p)
	if e != nil || got != j {
		t.Fatalf("read: %v %v", got, e)
	}
	if _, ok := recoveryOutcome(j, false); ok {
		t.Fatal("unknown installer released")
	}
	failed, ok := recoveryOutcome(j, true)
	if !ok || failed.Outcome != "failed" {
		t.Fatal("pending inferred success")
	}
	if e = removeInstallJournal(p, j.Attempt); e == nil {
		t.Fatal("removed pending")
	}
	other := failed
	other.Attempt = strings.Repeat("b", 32)
	if e = writeInstallJournal(p, other, false); e == nil {
		t.Fatal("wrong attempt replaced")
	}
	if e = writeInstallJournal(p, failed, false); e != nil {
		t.Fatal(e)
	}
	got, e = readInstallJournal(p)
	if e != nil || got != failed {
		t.Fatalf("terminal: %v %v", got, e)
	}
	if e = writeInstallJournal(p, failed, false); e == nil {
		t.Fatal("rewrote terminal")
	}
	if e = removeInstallJournal(p, other.Attempt); e == nil {
		t.Fatal("wrong attempt removed")
	}
	if e = removeInstallJournal(p, j.Attempt); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("not removed")
	}
	j.Outcome = "succeeded"
	if got, ok = recoveryOutcome(j, true); !ok || got != j {
		t.Fatal("terminal success lost")
	}
}
func TestInstallJournalRejectsUnsafeStorage(t *testing.T) {
	root := t.TempDir()
	id := "01234567-0123-0123-0123-0123456789ab"
	if _, e := journalPath(root, "../escape"); e == nil {
		t.Fatal("invalid id accepted")
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(root, "nodeaevor-install-journal")); e != nil {
		t.Fatal(e)
	}
	if _, e := journalPath(root, id); e == nil {
		t.Fatal("symlink accepted")
	}
	root = t.TempDir()
	p, e := journalPath(root, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte(`{"attempt":"bad","outcome":"succeeded"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readInstallJournal(p); e == nil {
		t.Fatal("malformed journal accepted")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(root, "missing"), p); e != nil {
		t.Fatal(e)
	}
	if _, e = readInstallJournal(p); e == nil {
		t.Fatal("file symlink accepted")
	}
}

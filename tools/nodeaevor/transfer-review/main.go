// Offline operator-only tool. No source deletion and no live daemon requests.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/pterodactyl/wings/server/transferguard"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type plan struct {
	Version int    `json:"version"`
	Server  string `json:"server_uuid"`
	Attempt string `json:"attempt"`
	Source  int    `json:"source_node"`
	Target  int    `json:"target_node"`
	Backup  string `json:"backup_sha256"`
	Offline bool   `json:"reviewed_offline"`
	Side    string `json:"side,omitempty"`
	Outcome string `json:"outcome,omitempty"`
}

var uuid = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var hash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func canonicalDir(path string, private bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	r, e := filepath.EvalSymlinks(path)
	if e != nil || r != path {
		return false
	}
	s, e := os.Lstat(path)
	return e == nil && s.IsDir() && (!private || s.Mode().Perm() == 0700)
}
func run() error {
	root := flag.String("root", "", "Wings system root")
	vol := flag.String("volumes", "", "Wings volumes root")
	review := flag.String("review-dir", "", "existing 0700 private directory outside volumes, same filesystem for quarantine")
	file := flag.String("plan", "", "exact JSON plan from Panel")
	digest := flag.String("sha256", "", "SHA-256 of exact JSON bytes (no trailing newline)")
	node := flag.Int("node", 0, "local node ID")
	offline := flag.Bool("confirmed-offline", false, "attest both Wings daemons and all writers stopped and data verified")
	flag.Parse()
	if !*offline || *node < 1 || !canonicalDir(*root, false) || !canonicalDir(*vol, false) || !canonicalDir(*review, true) {
		return errors.New("offline confirmation and canonical directories required")
	}
	rel, e := filepath.Rel(*vol, *review)
	if e != nil || !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("review directory must be outside volumes")
	}
	f, e := os.Open(*file)
	if e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	f.Close()
	if e != nil || len(b) > 4096 || fmt.Sprintf("%x", sha256.Sum256(b)) != *digest {
		return errors.New("reviewed plan digest mismatch")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	var p plan
	var extra any
	if d.Decode(&p) != nil || d.Decode(&extra) != io.EOF || p.Version != 1 || !p.Offline || !uuid.MatchString(p.Server) || p.Attempt == "" || !transferguard.ValidAttempt(p.Attempt) || p.Source < 1 || p.Target < 1 || p.Source == p.Target || !hash.MatchString(p.Backup) {
		return errors.New("invalid reviewed plan")
	}
	side := p.Side
	if side == "" {
		side = "source"
	}
	if (side == "source" && *node != p.Source) || (side == "target" && *node != p.Target) || (side != "source" && side != "target") {
		return errors.New("node identity differs from plan")
	}
	jpath, e := transferguard.Path(*root, p.Server)
	if e != nil {
		return e
	}
	j, e := transferguard.Read(jpath)
	if e != nil || j.Attempt != p.Attempt || j.Side != side {
		return errors.New("journal identity differs")
	}
	if p.Outcome != "" && p.Outcome != "committed" && p.Outcome != "failed" {
		return errors.New("invalid authoritative result")
	}
	if p.Outcome == "committed" && side == "target" && j.State != "verified" {
		return errors.New("target receipt was not verified")
	}
	// Successful source cleanup is quarantine, never recursive deletion. A failed transfer's target is also quarantined if present.
	if p.Outcome == "" || p.Outcome == "committed" && side == "source" || p.Outcome == "failed" && side == "target" {
		src := filepath.Join(*vol, p.Server)
		if _, e = os.Lstat(src); e == nil {
			if !canonicalDir(src, false) {
				return errors.New("source data directory unsafe")
			}
			q := filepath.Join(*review, p.Server+"-"+p.Attempt+"-"+side)
			if e = os.Mkdir(q, 0700); e != nil {
				return e
			}
			if e = os.Rename(src, filepath.Join(q, "data")); e != nil {
				return e
			}
			for _, path := range []string{q, *vol, *review} {
				f, e := os.Open(path)
				if e != nil {
					return e
				}
				e = f.Sync()
				f.Close()
				if e != nil {
					return e
				}
			}
			fmt.Println("Preserved old data in private quarantine; no deletion.")
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if p.Outcome != "" && p.Outcome != "committed" && p.Outcome != "failed" {
		return errors.New("invalid authoritative result")
	}
	if e = transferguard.ReleaseReviewed(*root, p.Server, p.Attempt, side, *review); e != nil {
		return e
	}
	fmt.Println("Reviewed journal archived. Reconfirm current Panel binding before restarting Wings.")
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "Transfer review failed:", e)
		os.Exit(1)
	}
}

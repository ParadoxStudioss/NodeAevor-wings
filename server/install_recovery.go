package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment"
)

func (s *Server) installJournalPath() (string, error) {
	return journalPath(config.Get().System.RootDirectory, s.ID())
}

// StartInstallRecovery runs before the normal server boot. It holds the protected
// operation gate until an exact, stopped attempt can be acknowledged by Panel.
// It never starts, kills or removes an installer container.
func (s *Server) StartInstallRecovery(ctx context.Context) bool {
	if _, err := os.Lstat(filepath.Join(config.Get().System.RootDirectory, "nodeaevor-install-journal")); errors.Is(err, os.ErrNotExist) {
		return false
	}
	path, err := s.installJournalPath()
	if err == nil {
		_, err = readInstallJournal(path)
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	if !s.startInstalling() {
		return true
	}
	s.Sftp().CancelAll()
	s.waitInstallRecovery(ctx)
	return true
}

func (s *Server) waitInstallRecovery(ctx context.Context) {
	go func() {
		path, err := s.installJournalPath()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			if err == nil && s.recoverInstallJournal(ctx, path) {
				s.SetInstalling(false)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			path, err = s.installJournalPath()
		}
	}()
}
func (s *Server) recoverInstallJournal(ctx context.Context, path string) bool {
	j, err := readInstallJournal(path)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	if !s.installerStopped(ctx) {
		return false
	}
	outcome, ok := recoveryOutcome(j, true)
	if !ok {
		return false
	}
	if j.Outcome == "pending" {
		if err = writeInstallJournal(path, outcome, false); err != nil {
			return false
		}
	}
	if err = s.SyncInstallState(outcome.Outcome == "succeeded", outcome.Reinstall, outcome.Attempt); err != nil {
		return false
	}
	return removeInstallJournal(path, outcome.Attempt) == nil
}
func (s *Server) installerStopped(ctx context.Context) bool {
	cli, err := environment.Docker()
	if err != nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	state, err := cli.ContainerInspect(cctx, s.ID()+"_installer")
	return cerrdefs.IsNotFound(err) || (err == nil && state.State != nil && !state.State.Running && !state.State.Restarting && !state.State.Paused && (state.State.Status == "exited" || state.State.Status == "dead" || state.State.Status == "created"))
}

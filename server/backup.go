package server

import (
	"archive/tar"
	"context"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage08vault"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	cerrdefs "github.com/containerd/errdefs"

	"github.com/pterodactyl/wings/environment"
	"github.com/pterodactyl/wings/remote"
	"github.com/pterodactyl/wings/server/backup"
	"github.com/pterodactyl/wings/server/filesystem"
)

// Notifies the panel of a backup's state and returns an error if one is encountered
// while performing this action.
func (s *Server) notifyPanelOfBackup(uuid string, ad *backup.ArchiveDetails, successful bool) error {
	if err := s.client.SetBackupStatus(s.Context(), uuid, ad.ToRequest(successful)); err != nil {
		if !remote.IsRequestError(err) {
			s.Log().WithFields(log.Fields{
				"backup": uuid,
				"error":  err,
			}).Error("failed to notify panel of backup status due to wings error")
			return err
		}

		return errors.New(err.Error())
	}

	return nil
}

// Get all of the ignored files for a server based on its .pteroignore file in the root.
func (s *Server) getServerwideIgnoredFiles() (string, error) {
	f, st, err := s.Filesystem().File(".pteroignore")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	if st.Mode()&os.ModeSymlink != 0 || st.Size() > filesystem.MaxIgnoreLength {
		// Don't read a symlinked ignore file, or a file larger than the maximum list size.
		return "", nil
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	if err := filesystem.ValidateIgnore(string(b)); err != nil {
		return "", errors.WrapIf(err, "backup: invalid .pteroignore file")
	}
	return string(b), nil
}

// Backup performs a server backup and then emits the event over the server
// websocket. We let the actual backup system handle notifying the panel of the
// status, but that won't emit a websocket event.
func (s *Server) Backup(b backup.BackupInterface) error {
	release, err := s.EnterMinecraftActivity()
	if err != nil {
		return err
	}
	defer release()
	ignored := b.Ignored()
	if b.Ignored() == "" {
		if i, err := s.getServerwideIgnoredFiles(); err != nil {
			log.WithField("server", s.ID()).WithField("error", err).Warn("failed to get server-wide ignored files")
		} else {
			ignored = i
		}
	}

	ad, err := b.Generate(s.Context(), s.Filesystem(), ignored)
	if err != nil {
		if err := s.notifyPanelOfBackup(b.Identifier(), &backup.ArchiveDetails{}, false); err != nil {
			s.Log().WithFields(log.Fields{
				"backup": b.Identifier(),
				"error":  err,
			}).Warn("failed to notify panel of failed backup state")
		} else {
			s.Log().WithField("backup", b.Identifier()).Info("notified panel of failed backup state")
		}

		s.Events().Publish(BackupCompletedEvent+":"+b.Identifier(), map[string]interface{}{
			"uuid":          b.Identifier(),
			"is_successful": false,
			"checksum":      "",
			"checksum_type": "sha1",
			"file_size":     0,
		})

		return errors.WrapIf(err, "backup: error while generating server backup")
	}

	// Try to notify the panel about the status of this backup. If for some reason this request
	// fails, delete the archive from the daemon and return that error up the chain to the caller.
	if notifyError := s.notifyPanelOfBackup(b.Identifier(), ad, true); notifyError != nil {
		_ = b.Remove()

		s.Log().WithField("error", notifyError).Info("failed to notify panel of successful backup state")
		return notifyError
	} else {
		s.Log().WithField("backup", b.Identifier()).Info("notified panel of successful backup state")
	}

	// Emit an event over the socket so we can update the backup in realtime on
	// the frontend for the server.
	s.Events().Publish(BackupCompletedEvent+":"+b.Identifier(), map[string]interface{}{
		"uuid":          b.Identifier(),
		"is_successful": true,
		"checksum":      ad.Checksum,
		"checksum_type": "sha1",
		"file_size":     ad.Size,
	})

	// Stock completion remains independent of optional disaster-recovery capture.
	// The operator owns the destination and key; no server-controlled paths are accepted.
	if _, local := b.(*backup.LocalBackup); local && os.Getenv("NODEAEVOR_AUTO_VAULT_ROOT") != "" {
		max, me := strconv.ParseInt(os.Getenv("NODEAEVOR_AUTO_VAULT_MAX_BYTES"), 10, 64)
		quota, qe := strconv.ParseInt(os.Getenv("NODEAEVOR_AUTO_VAULT_QUOTA_BYTES"), 10, 64)
		state := "failed"
		if me == nil && qe == nil {
			ctx, cancel := context.WithTimeout(s.Context(), 10*time.Minute)
			_, captureErr := stage08vault.CaptureCompletedLocal(ctx, os.Getenv("NODEAEVOR_AUTO_VAULT_ROOT"), os.Getenv("NODEAEVOR_AUTO_VAULT_KEY_FILE"), s.ID(), b.Identifier(), b.Path(), ad.Checksum, ad.Size, max, quota)
			cancel()
			if captureErr == nil {
				state = "verified"
			}
		}
		s.Log().WithFields(log.Fields{"backup": b.Identifier(), "vault_state": state}).Info("NodeAevor optional vault capture outcome")
		s.Events().Publish("nodeaevor:vault-capture:"+b.Identifier(), map[string]interface{}{"uuid": b.Identifier(), "state": state})
	}
	return nil
}

// RestoreBackup calls the Restore function on the provided backup. Once this
// restoration is completed an event is emitted to the websocket to notify the
// Panel that is has been completed. If truncate is set, all of the server's
// files are deleted once it has stopped, before the backup is restored.
//
// In addition to the websocket event an API call is triggered to notify the
// Panel of the new state.
func (s *Server) RestoreBackup(b backup.BackupInterface, reader io.ReadCloser, truncate bool, attempt ...string) (err error) {
	// Local backups will not pass a reader through to this function, so check first
	// to make sure it is a valid reader before trying to close it.
	if reader != nil {
		defer reader.Close()
	}
	// Send an API call to the Panel as soon as this function is done running so that
	// the Panel is informed of the restoration status of this backup.
	var correlated remote.CorrelatedRestoreClient
	if len(attempt) > 1 {
		return errors.New("restore: invalid attempt count")
	}
	if len(attempt) == 1 && attempt[0] != "" {
		var ok bool
		correlated, ok = s.client.(remote.CorrelatedRestoreClient)
		if !ok {
			return errors.New("restore: correlated callback unavailable")
		}
	}
	defer func() {
		var rerr error
		if correlated != nil {
			rerr = correlated.SendCorrelatedRestorationStatus(s.Context(), b.Identifier(), attempt[0], err == nil)
		} else {
			rerr = s.client.SendRestorationStatus(s.Context(), b.Identifier(), err == nil)
		}
		if rerr != nil {
			s.Log().WithField("backup", b.Identifier()).Error("failed to notify Panel of backup restoration status; reconcile with Panel")
		}
	}()

	// Don't try to restore the server until we have completely stopped the running
	// instance, otherwise you'll likely hit all types of write errors. The server
	// cannot be started again while it is being restored.
	if s.Environment.State() != environment.ProcessOfflineState {
		if err = s.Environment.WaitForStop(s.Context(), 2*time.Minute, false); err != nil {
			if !cerrdefs.IsNotFound(err) {
				return errors.WrapIf(err, "server/backup: restore: failed to wait for container stop")
			}
		}
	}

	if truncate {
		s.Log().Info("deleting server files before restoring backup")
		if err = s.Filesystem().TruncateRootDirectory(); err != nil {
			return errors.WrapIf(err, "server/backup: restore: failed to delete server files")
		}
	}

	// Attempt to restore the backup to the server by running through each entry
	// in the file one at a time and writing them to the disk.
	s.Log().Debug("starting file writing process for backup restoration")
	err = b.Restore(s.Context(), reader, func(file string, info fs.FileInfo, r io.ReadCloser) error {
		defer r.Close()
		s.Events().Publish(DaemonMessageEvent, "(restoring): "+file)
		return s.restoreEntry(file, info, r)
	})

	return errors.WithStackIf(err)
}

// restoreEntry restores a single entry of a backup archive.
func (s *Server) restoreEntry(file string, info fs.FileInfo, r io.Reader) error {
	switch {
	case info.IsDir():
		return s.Filesystem().CreateDirectory(file, "/")
	case info.Mode()&fs.ModeSymlink != 0:
		h, ok := info.Sys().(*tar.Header)
		if !ok || h.Linkname == "" {
			return nil
		}
		if err := s.Filesystem().CreateDirectory(filepath.Dir(file), "/"); err != nil {
			return err
		}
		if err := s.Filesystem().Symlink(h.Linkname, file); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		return nil
	case !info.Mode().IsRegular():
		// Hard links, devices and other special files are not restored.
		return nil
	}

	// TODO: since this will be called a lot, it may be worth adding an optimized
	// Write with Chtimes method to the UnixFS that is able to re-use the
	// same dirfd and file name.
	if err := s.Filesystem().Write(file, r, info.Size(), info.Mode()); err != nil {
		return err
	}
	atime := info.ModTime()
	return s.Filesystem().Chtimes(file, atime, atime)
}

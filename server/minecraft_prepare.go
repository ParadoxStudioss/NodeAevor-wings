package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment"
	"github.com/pterodactyl/wings/environment/docker"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17lease"
)

// A single preparation per daemon bounds backup I/O and disk pressure. This
// capability is deliberately snapshot-only: no installer, file replacement,
// runtime mutation or live startup is authorized by the preparation receipt.
var minecraftPreparationSlots = make(chan struct{}, 1)

func (s *Server) minecraftStopped(ctx context.Context, stop bool) error {
	e, ok := s.Environment.(*docker.Environment)
	if !ok {
		return errors.New("Docker environment required")
	}
	ins, err := e.ContainerInspect(ctx)
	if err != nil || ins.State == nil || ins.State.Restarting || ins.State.Paused || ins.State.Dead {
		return errors.New("authoritative container state unavailable")
	}
	if ins.State.Running {
		if !stop {
			return errors.New("container still running")
		}
		// Never force kill for an update. A timeout is a failed preparation, not
		// permission to snapshot a running game or modify its world.
		// Do not use the egg's generic Stop handler: a configured signal may
		// be SIGKILL. Minecraft must receive its own graceful stop command.
		if !e.IsAttached() || e.SendCommand("stop") != nil {
			return errors.New("Minecraft graceful stop unavailable")
		}
		stopCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			ins, err = e.ContainerInspect(stopCtx)
			if err != nil || ins.State == nil || ins.State.Restarting || ins.State.Paused || ins.State.Dead {
				return errors.New("graceful stop not verified")
			}
			if !ins.State.Running {
				break
			}
			select {
			case <-stopCtx.Done():
				return stopCtx.Err()
			case <-ticker.C:
			}
		}
	}
	s.Environment.SetState(environment.ProcessOfflineState)
	return nil
}
func (s *Server) rememberMinecraftRecovery(ticket *stage17lease.Ticket) {
	s.minecraftRecoveryMu.Lock()
	defer s.minecraftRecoveryMu.Unlock()
	s.minecraftRecovery = ticket
}

// RestoreMinecraftAdmission is called before automatic daemon startup. Even a
// corrupt marker blocks server mutation and boot until operator repair.
func (s *Server) RestoreMinecraftAdmission() bool {
	live, liveErr := stage17lease.LiveActive(config.Get().System.RootDirectory, s.ID())
	if !errors.Is(liveErr, os.ErrNotExist) {
		attempt := live.Attempt
		if liveErr != nil {
			attempt = "00000000000000000000000000000000"
		}
		if ticket, err := s.minecraftGate.Acquire(attempt); err == nil {
			s.rememberMinecraftRecovery(ticket)
		}
		return true
	}
	r, err := stage17lease.Active(config.Get().System.RootDirectory, s.ID())
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	attempt := r.Attempt
	if err != nil {
		attempt = "00000000000000000000000000000000"
	}
	ticket, err := s.minecraftGate.Acquire(attempt)
	if err == nil {
		s.rememberMinecraftRecovery(ticket)
	}
	return true
}

// ReserveMinecraftPreparation admits the job before returning an asynchronous
// acknowledgement. A stored attempt is never replayed, even after restart.
func (s *Server) ReserveMinecraftPreparation(attempt, plan string) (func(), error) {
	if len(config.Get().AllowedMounts) != 0 || len(s.Config().snapshot().Mounts) != 0 || s.IsSuspended() || filepath.Clean(s.Filesystem().Path()) != filepath.Join(config.Get().System.Data, s.ID()) {
		return nil, errors.New("shared/custom mounts or suspension are unsupported")
	}
	select {
	case minecraftPreparationSlots <- struct{}{}:
	default:
		return nil, stage17lease.ErrBusy
	}
	ticket, err := s.reserveMinecraftMaintenance(attempt)
	if err != nil {
		<-minecraftPreparationSlots
		return nil, err
	}
	root := config.Get().System.RootDirectory
	job, err := stage17lease.Begin(root, s.ID(), attempt, plan)
	if err != nil {
		<-minecraftPreparationSlots
		if _, e := stage17lease.Active(root, s.ID()); errors.Is(e, os.ErrNotExist) {
			ticket.Release()
		} else {
			s.rememberMinecraftRecovery(ticket)
		}
		return nil, err
	}
	return func() {
		defer func() { <-minecraftPreparationSlots }()
		ctx, cancel := context.WithTimeout(s.Context(), 20*time.Minute)
		defer cancel()
		r := stage17lease.Receipt{Server: s.ID(), Attempt: attempt, Plan: plan, State: "aborted", Observed: time.Now().Unix()}
		if err := s.minecraftStopped(ctx, true); err == nil {
			if result, err := stage17lease.Capture(ctx, s.Filesystem().Path(), job, stage17lease.MaxSnapshotBytes); err == nil {
				if err = s.minecraftStopped(ctx, false); err == nil {
					r.State = "snapshot_ready"
					r.ArchiveSHA256 = result.ArchiveSHA256
					r.InventorySHA256 = result.InventorySHA256
					r.ArchiveBytes = result.ArchiveBytes
				}
			}
		}
		r.Observed = time.Now().Unix()
		if err := stage17lease.Finish(root, r); err != nil {
			s.rememberMinecraftRecovery(ticket)
			s.Log().Warn("Minecraft preparation receipt uncertain; maintenance fence retained")
			return
		}
		ticket.Release()
		s.Log().WithField("state", r.State).Info("Minecraft snapshot-only preparation finished; no live installation")
	}, nil
}

// ReconcileMinecraftPreparation can retire only a recovered exact journal,
// never an active in-process worker. An interrupted snapshot is not resumed.
func (s *Server) ReconcileMinecraftPreparation(attempt string) error {
	s.minecraftRecoveryMu.Lock()
	defer s.minecraftRecoveryMu.Unlock()
	ticket := s.minecraftRecovery
	if ticket == nil || ticket.Attempt() != attempt {
		return errors.New("no matching recovered preparation")
	}
	root := config.Get().System.RootDirectory
	r, err := stage17lease.Active(root, s.ID())
	if err != nil || r.Attempt != attempt {
		return errors.New("recovered journal requires operator review")
	}
	ctx, cancel := context.WithTimeout(s.Context(), 2*time.Minute)
	defer cancel()
	if err = s.minecraftStopped(ctx, false); err != nil {
		return err
	}
	final, err := stage17lease.JobReceipt(root, s.ID(), attempt)
	if errors.Is(err, os.ErrNotExist) {
		final = r
		final.State = "aborted"
		final.Observed = time.Now().Unix()
	} else if err != nil {
		return err
	} else if final.State == "snapshot_ready" {
		job := filepath.Join(root, "nodeaevor-minecraft-prepare", s.ID(), attempt)
		if err = stage17lease.VerifyStoredArchive(ctx, job, final); err != nil {
			return err
		}
	}
	if err = stage17lease.Finish(root, final); err != nil {
		return err
	}
	if !ticket.Release() {
		return errors.New("maintenance owner mismatch")
	}
	s.minecraftRecovery = nil
	return nil
}

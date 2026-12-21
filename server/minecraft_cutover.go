package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment"
	"github.com/pterodactyl/wings/environment/docker"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17lease"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17status"
	"github.com/pterodactyl/wings/remote"
	"golang.org/x/sys/unix"
)

// The current adapter is restricted to an already reviewed immutable runtime,
// no custom mounts, and a private bridge. Network isolation from game clients
// is an operator prerequisite for rollback; this does not manage host firewall rules.
func minecraftDigest(data configurationData, process any) (string, error) {
	raw, err := json.Marshal(struct {
		Settings configurationData
		Process  any
	}{data, process})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
func (s *Server) minecraftConfigurationDigest() (string, error) {
	return minecraftDigest(s.Config().snapshot().configurationData, s.ProcessConfiguration())
}
func minecraftRuntimeData(data configurationData, r stage17lease.Cutover) (configurationData, error) {
	if r.Runtime == nil {
		return data, nil
	}
	if data.Container.Image != r.Runtime.PreviousImage {
		return data, errors.New("previous runtime changed")
	}
	vars, err := r.Runtime.Apply(data.EnvVars)
	if err != nil {
		return data, err
	}
	data.EnvVars = environment.Variables(vars)
	data.Container.Image = r.Image
	return data, nil
}
func (s *Server) minecraftFreshConfig(ctx context.Context) (remote.ServerConfigurationResponse, configurationData, string, error) {
	fresh, e := s.client.GetServerConfiguration(ctx, s.ID())
	data := configurationData{CrashDetectionEnabled: config.Get().System.CrashDetection.CrashDetectionEnabled}
	if e != nil {
		return fresh, data, "", e
	}
	if e = json.Unmarshal(fresh.Settings, &data); e != nil {
		return fresh, data, "", e
	}
	digest, e := minecraftDigest(data, fresh.ProcessConfiguration)
	return fresh, data, digest, e
}
func (s *Server) minecraftCutoverConfiguration(ctx context.Context, r stage17lease.Cutover, target bool, committed ...bool) error {
	local, err := s.minecraftConfigurationDigest()
	expected := r.ConfigSHA
	image := r.Image
	if r.Runtime != nil {
		image = r.Runtime.PreviousImage
		if target {
			expected = r.TargetSHA
			image = r.Image
		}
	}
	if err != nil || local != expected {
		return errors.New("reserved configuration changed")
	}
	cfg := s.Config().snapshot()
	network := config.Get().Docker.Network
	if cfg.Suspended || cfg.Container.Image != image || len(cfg.Mounts) != 0 || len(config.Get().AllowedMounts) != 0 || network.Driver != "bridge" || network.Name == "" || network.Mode != network.Name || filepath.Clean(s.Filesystem().Path()) != filepath.Join(config.Get().System.Data, s.ID()) {
		return errors.New("unsupported live cutover configuration")
	}
	_, _, fresh, err := s.minecraftFreshConfig(ctx)
	remoteExpected := r.ConfigSHA
	if len(committed) == 1 && committed[0] && r.Runtime != nil && target {
		remoteExpected = r.TargetSHA
	}
	if err != nil || fresh != remoteExpected {
		return errors.New("Panel configuration changed or not synchronized")
	}
	return nil
}

// After a confirmed rollback, reload the original authoritative Panel config.
// A committed target must never be silently rolled back to the old world.
func (s *Server) minecraftRestoreConfig(ctx context.Context, r stage17lease.Cutover) error {
	fresh, _, digest, err := s.minecraftFreshConfig(ctx)
	if err != nil || digest != r.ConfigSHA {
		return errors.New("original Panel configuration unavailable")
	}
	if err = s.SyncWithConfiguration(fresh); err != nil {
		return err
	}
	s.SyncWithEnvironment()
	return nil
}
func (s *Server) minecraftCutoverHealth(ctx context.Context, r stage17lease.Cutover, committed ...bool) error {
	e, ok := s.Environment.(*docker.Environment)
	if !ok {
		return errors.New("Docker required")
	}
	cfg := config.Get().Docker.Network
	probe, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	success := 0
	for {
		if err := s.minecraftCutoverConfiguration(probe, r, true, committed...); err != nil {
			return err
		}
		ins, err := e.ContainerInspect(probe)
		if err != nil || ins.State == nil || !ins.State.Running || ins.State.Restarting || ins.State.Paused || ins.HostConfig == nil || string(ins.HostConfig.NetworkMode) != cfg.Name || ins.NetworkSettings == nil {
			return errors.New("candidate container not running")
		}
		ep := ins.NetworkSettings.Networks[cfg.Name]
		if ep == nil {
			return errors.New("container endpoint unavailable")
		}
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			return err
		}
		local := []netip.Addr{}
		for _, a := range addresses {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				return err
			}
			local = append(local, p.Addr())
		}
		port := s.MinecraftStatusPort()
		endpoint, err := stage17status.Endpoint(ep.IPAddress, cfg.Interfaces.V4.Subnet, cfg.Interfaces.V4.Gateway, port, local)
		if err != nil {
			return err
		}
		counts, err := stage17status.ProbeVersion(probe, endpoint, port, r.Game)
		if counts.Online != 0 {
			return stage17lease.ErrUnsafeRollback
		}
		if err == nil {
			success++
			if success >= 2 {
				return nil
			}
		} else {
			success = 0
		}
		select {
		case <-probe.Done():
			return probe.Err()
		case <-ticker.C:
		}
	}
}
func (s *Server) minecraftCutoverOps(r stage17lease.Cutover) stage17lease.CutoverOps {
	return stage17lease.CutoverOps{
		Stop: func(ctx context.Context) error { return s.minecraftStopped(ctx, true) },
		Exchange: func(a, b string) error {
			return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
		},
		Boot: func(ctx context.Context) error {
			if err := s.minecraftCutoverConfiguration(ctx, r, false); err != nil {
				return err
			}
			if err := s.minecraftStopped(ctx, false); err != nil {
				return err
			}
			if err := s.Filesystem().RefreshAfterMinecraftCutover(); err != nil {
				return err
			}
			if r.Runtime != nil {
				target, err := minecraftRuntimeData(s.Config().snapshot().configurationData, r)
				if err != nil {
					return err
				}
				digest, err := minecraftDigest(target, s.ProcessConfiguration())
				if err != nil || digest != r.TargetSHA {
					return errors.New("target configuration mismatch")
				}
				s.cfg.mu.Lock()
				s.cfg.configurationData = target
				s.cfg.mu.Unlock()
			}
			s.SyncWithEnvironment()
			return s.Environment.Start(ctx)
		},
		Health: func(ctx context.Context) error { return s.minecraftCutoverHealth(ctx, r) },
	}
}

func (s *Server) ReserveMinecraftCutover(r stage17lease.Cutover) (func(), error) {
	if r.Server != s.ID() || r.Phase != "reserved" {
		return nil, errors.New("cutover binding invalid")
	}
	stage, err := stage17lease.StagedPath(config.Get().System.Data, s.ID(), r.Attempt)
	if err != nil {
		return nil, err
	}
	select {
	case minecraftPreparationSlots <- struct{}{}:
	default:
		return nil, stage17lease.ErrBusy
	}
	ticket, err := s.reserveMinecraftMaintenance(r.Attempt)
	if err != nil {
		<-minecraftPreparationSlots
		return nil, err
	}
	root := config.Get().System.RootDirectory
	r.ConfigSHA, err = s.minecraftConfigurationDigest()
	if err != nil {
		<-minecraftPreparationSlots
		ticket.Release()
		return nil, err
	}
	if r.Runtime != nil {
		if os.Getenv("NODEAEVOR_MINECRAFT_RUNTIME_SWITCH") != "true" {
			<-minecraftPreparationSlots
			ticket.Release()
			return nil, errors.New("runtime switching disabled")
		}
		var target configurationData
		target, err = minecraftRuntimeData(s.Config().snapshot().configurationData, r)
		if err == nil {
			r.TargetSHA, err = minecraftDigest(target, s.ProcessConfiguration())
		}
		if err != nil || r.TargetSHA == r.ConfigSHA {
			<-minecraftPreparationSlots
			ticket.Release()
			return nil, errors.New("runtime patch invalid")
		}
	} else {
		r.TargetSHA = ""
	}
	if err = stage17lease.BeginLive(root, r); err != nil {
		<-minecraftPreparationSlots
		if _, e := stage17lease.LiveActive(root, s.ID()); errors.Is(e, os.ErrNotExist) {
			ticket.Release()
		} else {
			s.rememberMinecraftRecovery(ticket)
		}
		return nil, err
	}
	return func() {
		defer func() { <-minecraftPreparationSlots }()
		ctx, cancel := context.WithTimeout(s.Context(), 30*time.Minute)
		defer cancel()
		ops := s.minecraftCutoverOps(r)
		// Recheck the fresh Panel configuration before even stopping the server.
		err := s.minecraftCutoverConfiguration(ctx, r, false)
		if err == nil {
			_, err = stage17lease.InventorySize(ctx, stage, s.DiskSpace())
		}
		if err == nil {
			err = stage17lease.RunCutover(ctx, root, s.Filesystem().Path(), stage, &r, ops)
		}
		if err != nil && r.Phase == "reserved" {
			err = stage17lease.RollbackCutover(ctx, root, s.Filesystem().Path(), stage, &r, ops)
		}
		if err == nil && r.Phase == "healthy" && r.Runtime != nil {
			s.rememberMinecraftRecovery(ticket)
			s.Log().Info("Minecraft runtime healthy; awaiting authoritative Panel commit")
			return
		}
		if err == nil && r.Phase != "aborted" {
			if r.Phase == "rolled_back" {
				err = s.Filesystem().RefreshAfterMinecraftCutover()
				if err == nil && r.Runtime != nil {
					err = s.minecraftRestoreConfig(ctx, r)
				}
			}
			if err == nil {
				err = s.minecraftCutoverConfiguration(ctx, r, false)
			}
		}
		if err == nil {
			err = stage17lease.FinishLive(root, r)
		}
		if err != nil {
			s.rememberMinecraftRecovery(ticket)
			s.Log().Warn("Minecraft cutover needs operator recovery; fence retained")
			return
		}
		ticket.Release()
		s.Log().WithField("phase", r.Phase).Info("Minecraft cutover completed")
	}, nil
}

// Reconcile only an exact recovered journal; no active worker can be interrupted.
// A terminal health receipt is historical; failed or interrupted activation is
// restored to its stopped original tree and must be started by the operator.
func (s *Server) ReconcileMinecraftCutover(attempt string, commitRuntime bool) error {
	s.minecraftRecoveryMu.Lock()
	defer s.minecraftRecoveryMu.Unlock()
	ticket := s.minecraftRecovery
	if ticket == nil || ticket.Attempt() != attempt {
		return errors.New("no matching recovered cutover")
	}
	root := config.Get().System.RootDirectory
	r, err := stage17lease.LiveActive(root, s.ID())
	if err != nil || r.Attempt != attempt {
		return errors.New("invalid recovery journal")
	}
	ctx, cancel := context.WithTimeout(s.Context(), 5*time.Minute)
	defer cancel()
	if r.Runtime != nil {
		fresh, _, digest, e := s.minecraftFreshConfig(ctx)
		if e != nil {
			return e
		}
		if commitRuntime {
			if r.Phase != "healthy" || digest != r.TargetSHA {
				return errors.New("authoritative target configuration not committed")
			}
			// Commit was made durably by Panel. Never restore the old world now.
			if e = s.SyncWithConfiguration(fresh); e != nil {
				return e
			}
			s.SyncWithEnvironment()
			// Re-observe the running target under the committed remote configuration.
			// If it has failed, retain the fence; a committed runtime cannot restore an older world.
			if e = s.minecraftCutoverHealth(ctx, r, true); e != nil {
				return e
			}
		} else {
			if digest != r.ConfigSHA {
				return errors.New("runtime transaction configuration unresolved")
			}
			if r.Phase != "aborted" && r.Phase != "rolled_back" {
				// Explicit isolated-maintenance recovery before Panel commit.
				stage, e := stage17lease.StagedPath(config.Get().System.Data, s.ID(), attempt)
				if e != nil {
					return e
				}
				if e = stage17lease.RollbackCutover(ctx, root, s.Filesystem().Path(), stage, &r, s.minecraftCutoverOps(r)); e != nil {
					return e
				}
			}
			if r.Phase != "aborted" {
				if e = s.Filesystem().RefreshAfterMinecraftCutover(); e != nil {
					return e
				}
				if e = s.minecraftRestoreConfig(ctx, r); e != nil {
					return e
				}
			}
		}
	} else {
		if commitRuntime {
			return errors.New("not a runtime transaction")
		}
		switch r.Phase {
		case "healthy", "aborted", "rolled_back":
		default:
			stage, e := stage17lease.StagedPath(config.Get().System.Data, s.ID(), attempt)
			if e != nil {
				return e
			}
			if err = stage17lease.RollbackCutover(ctx, root, s.Filesystem().Path(), stage, &r, s.minecraftCutoverOps(r)); err != nil {
				return err
			}
		}
		if r.Phase != "aborted" {
			if err = s.Filesystem().RefreshAfterMinecraftCutover(); err != nil {
				return err
			}
			if err = s.minecraftCutoverConfiguration(ctx, r, false); err != nil {
				return err
			}
		}
	}
	if err = stage17lease.FinishLive(root, r, commitRuntime); err != nil {
		return err
	}
	if !ticket.Release() {
		return errors.New("maintenance owner mismatch")
	}
	s.minecraftRecovery = nil
	return nil
}

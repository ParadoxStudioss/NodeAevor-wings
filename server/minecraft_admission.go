package server

import "github.com/pterodactyl/wings/internal/nodeaevor/stage17lease"

// EnterMinecraftActivity holds admission through the actual operation, including
// background work. This does not change ordinary stock concurrency.
func (s *Server) EnterMinecraftActivity() (func(), error) { return s.minecraftGate.Enter() }

// reserveMinecraftMaintenance is intentionally private. Live callers need a
// durable journal, authoritative Docker stop and verified backup before acquiring
// permission to mutate any server data. This process-local gate alone is not that.
func (s *Server) reserveMinecraftMaintenance(attempt string) (*stage17lease.Ticket, error) {
	s.protectedMu.Lock()
	defer s.protectedMu.Unlock()
	if s.IsInstalling() || s.IsTransferring() || s.IsRestoring() || s.ExecutingPowerAction() {
		return nil, stage17lease.ErrBusy
	}
	return s.minecraftGate.Acquire(attempt)
}

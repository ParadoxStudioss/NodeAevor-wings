package router

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment/docker"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17status"
)

var gameProbes = make(chan struct{}, 4)

// Existing authenticated Panel API only. No caller-supplied host, port or protocol.
func getNodeAevorMinecraftStatus(c *gin.Context) {
	if os.Getenv("NODEAEVOR_MINECRAFT_STATUS") != "true" {
		c.Status(http.StatusNotFound)
		return
	}
	select {
	case gameProbes <- struct{}{}:
		defer func() { <-gameProbes }()
	default:
		c.Status(http.StatusTooManyRequests)
		return
	}
	s := ExtractServer(c)
	unknown := func() {
		c.JSON(http.StatusOK, gin.H{"capability": "nodeaevor.minecraft.status.v1", "state": "unknown", "counts": nil})
	}
	if s.IsInProtectedState() || s.IsSuspended() {
		unknown()
		return
	}
	e, ok := s.Environment.(*docker.Environment)
	if !ok {
		unknown()
		return
	}
	cfg := config.Get().Docker.Network
	// Do not probe host networking, arbitrary dedicated bridges or unknown driver configurations.
	if cfg.Driver != "bridge" || cfg.Name == "" || cfg.Mode != cfg.Name {
		unknown()
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	ins, err := e.ContainerInspect(ctx)
	if err != nil || ins.State == nil || !ins.State.Running || ins.HostConfig == nil || string(ins.HostConfig.NetworkMode) != cfg.Name || ins.NetworkSettings == nil {
		unknown()
		return
	}
	ep, ok := ins.NetworkSettings.Networks[cfg.Name]
	if !ok || ep == nil {
		unknown()
		return
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		unknown()
		return
	}
	local := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			local = append(local, p.Addr())
		} else if addr, e := netip.ParseAddr(a.String()); e == nil {
			local = append(local, addr)
		} else {
			unknown()
			return
		}
	}
	port := s.MinecraftStatusPort()
	endpoint, err := stage17status.Endpoint(ep.IPAddress, cfg.Interfaces.V4.Subnet, cfg.Interfaces.V4.Gateway, port, local)
	if err != nil {
		unknown()
		return
	}
	counts, err := stage17status.Probe(ctx, endpoint, port)
	if err != nil {
		unknown()
		return
	}
	// The counts are an observation supplied by the game process, not verified player identity or uptime.
	c.JSON(http.StatusOK, gin.H{"capability": "nodeaevor.minecraft.status.v1", "state": "observed", "counts": counts, "observed_at": time.Now().Unix()})
}

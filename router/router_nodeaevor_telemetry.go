package router

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage11telemetry"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage14crash"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/system"
)

var telemetryLock sync.Mutex
var telemetryCached gin.H
var telemetryAt time.Time

// Only the existing authenticated Panel route can request this optional view.
// Do not accept caller-controlled paths, dimensions or polling frequency.
func getNodeAevorTelemetry(c *gin.Context) {
	if os.Getenv("NODEAEVOR_HOST_TELEMETRY") != "true" {
		c.Status(http.StatusNotFound)
		return
	}
	if !telemetryLock.TryLock() {
		c.Status(http.StatusTooManyRequests)
		return
	}
	defer telemetryLock.Unlock()
	if time.Since(telemetryAt) < 5*time.Second && telemetryCached != nil {
		c.JSON(http.StatusOK, telemetryCached)
		return
	}
	s, err := stage11telemetry.Collect(config.Get().System.Data)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	result := gin.H{"capability": "nodeaevor.telemetry.v1", "sample": s, "inventory": gin.H{"version": system.Version, "architecture": runtime.GOARCH, "os": runtime.GOOS, "logical_cpus": runtime.NumCPU(), "docker_available": false}}
	inv := result["inventory"].(gin.H)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	v, i, e := system.GetDockerInfo(ctx)
	if e == nil {
		inv["docker_available"] = true
		inv["docker_version"] = v.Version
		inv["containers_total"] = i.Containers
		inv["containers_running"] = i.ContainersRunning
		inv["kernel"] = i.KernelVersion
		inv["os"] = i.OperatingSystem
	}
	if os.Getenv("NODEAEVOR_CRASH_TELEMETRY") == "true" {
		servers := middleware.ExtractManager(c).Snapshot()
		if len(servers) <= 500 {
			observed := time.Now().Unix()
			signals := make([]stage14crash.Signal, 0)
			for _, srv := range servers {
				if signal, ok := stage14crash.Observe(config.Get().System.RootDirectory, srv.ID(), observed, srv.Environment.State() == environment.ProcessRunningState); ok {
					signals = append(signals, signal)
				}
			}
			result["crash_signals"] = gin.H{"capability": "nodeaevor.crash.v1", "observed_at": observed, "servers": signals}
		}
	}
	telemetryCached = result
	telemetryAt = time.Now()
	c.JSON(http.StatusOK, result)
}

package router

import (
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17lease"
	"net/http"
	"os"
	"regexp"
)

var minecraftAttempt = regexp.MustCompile(`^[a-f0-9]{32}$`)
var minecraftPlanDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func postNodeAevorMinecraftPrepare(c *gin.Context) {
	if os.Getenv("NODEAEVOR_MINECRAFT_PREPARE") != "true" {
		c.Status(http.StatusNotFound)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2048)
	var data struct {
		Attempt string `json:"attempt"`
		Plan    string `json:"plan_digest"`
		Confirm bool   `json:"confirm_stop"`
	}
	if err := c.ShouldBindJSON(&data); err != nil || !minecraftAttempt.MatchString(data.Attempt) || !minecraftPlanDigest.MatchString(data.Plan) || !data.Confirm {
		c.Status(http.StatusBadRequest)
		return
	}
	s := ExtractServer(c)
	run, err := s.ReserveMinecraftPreparation(data.Attempt, data.Plan)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Minecraft snapshot preparation refused; existing operation or unsupported configuration."})
		return
	}
	go run()
	c.JSON(http.StatusAccepted, gin.H{"attempt": data.Attempt, "plan_digest": data.Plan, "server_uuid": s.ID(), "state": "preparing", "live_installation": false})
}
func getNodeAevorMinecraftPreparation(c *gin.Context) {
	// Permit status/recovery after disabling preparation; no mutation beyond
	// retiring the exact recovered snapshot-only reservation is exposed.
	attempt := c.Param("attempt")
	if !minecraftAttempt.MatchString(attempt) {
		c.Status(http.StatusBadRequest)
		return
	}
	r, err := stage17lease.Status(config.Get().System.RootDirectory, ExtractServer(c).ID(), attempt)
	if errors.Is(err, os.ErrNotExist) {
		c.Status(http.StatusNotFound)
		return
	}
	if err != nil {
		c.Status(http.StatusConflict)
		return
	}
	c.JSON(http.StatusOK, r)
}
func postNodeAevorMinecraftPreparationReconcile(c *gin.Context) {
	attempt := c.Param("attempt")
	if !minecraftAttempt.MatchString(attempt) {
		c.Status(http.StatusBadRequest)
		return
	}
	if err := ExtractServer(c).ReconcileMinecraftPreparation(attempt); err != nil {
		c.Status(http.StatusConflict)
		return
	}
	c.Status(http.StatusNoContent)
}

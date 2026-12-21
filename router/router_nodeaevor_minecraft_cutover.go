package router

import (
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage17lease"
	"net/http"
	"os"
	"time"
)

func postNodeAevorMinecraftCutover(c *gin.Context) {
	if os.Getenv("NODEAEVOR_MINECRAFT_LIVE") != "true" {
		c.Status(http.StatusNotFound)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var data struct {
		Receipt stage17lease.Cutover `json:"receipt"`
		Confirm bool                 `json:"confirm_isolated_maintenance"`
	}
	if err := c.ShouldBindJSON(&data); err != nil || !data.Confirm {
		c.Status(http.StatusBadRequest)
		return
	}
	s := ExtractServer(c)
	r := data.Receipt
	r.Observed = time.Now().Unix()
	r.Phase = "reserved"
	if r.Server != s.ID() {
		c.Status(http.StatusBadRequest)
		return
	}
	run, err := s.ReserveMinecraftCutover(r)
	if err != nil {
		c.Status(http.StatusConflict)
		return
	}
	saved, readErr := stage17lease.ObserveLive(config.Get().System.RootDirectory, s.ID(), r.Attempt)
	go run()
	if readErr != nil {
		c.Status(http.StatusConflict)
		return
	}
	c.JSON(http.StatusAccepted, saved)
}
func getNodeAevorMinecraftCutover(c *gin.Context) {
	r, err := stage17lease.ObserveLive(config.Get().System.RootDirectory, ExtractServer(c).ID(), c.Param("attempt"))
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
func postNodeAevorMinecraftCutoverReconcile(c *gin.Context) {
	if err := ExtractServer(c).ReconcileMinecraftCutover(c.Param("attempt"), c.Query("commit_runtime") == "true"); err != nil {
		c.Status(http.StatusConflict)
		return
	}
	c.Status(http.StatusNoContent)
}

package router

import (
	"context"
	"net/http"
	"strings"
	"time"

	"emperror.dev/errors"
	"github.com/gin-gonic/gin"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/environment"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/server"
	"github.com/pterodactyl/wings/server/installer"
	"github.com/pterodactyl/wings/server/transfer"
	"github.com/pterodactyl/wings/server/transferguard"
)

// Data passed over to initiate a server transfer.
type serverTransferRequest struct {
	Attempt string                  `json:"transfer_attempt,omitempty"`
	URL     string                  `binding:"required" json:"url"`
	Token   string                  `binding:"required" json:"token"`
	Server  installer.ServerDetails `json:"server"`
}

// postServerTransfer handles the start of a transfer for a server.
func postServerTransfer(c *gin.Context) {
	var data serverTransferRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}

	if !transferguard.ValidAttempt(data.Attempt) {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid transfer attempt."})
		return
	}
	s := ExtractServer(c)

	// Mark the server as being transferred, which blocks it from starting. This
	// fails if a transfer is already in progress, or if the server is being
	// installed or restored. There will be another endpoint for resetting this
	// value either by deleting the server, or by canceling the transfer.
	if !s.StartTransferring() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "The server cannot be transferred while it is being transferred, installed, or restored.",
		})
		return
	}

	if data.Attempt != "" {
		if err := transferguard.Begin(config.Get().System.RootDirectory, s.ID(), data.Attempt, "source"); err != nil {
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Existing or unavailable source transfer journal; operator review required."})
			return
		}
	}
	manager := middleware.ExtractManager(c)

	notifyPanelOfFailure := func() {
		if err := notifyTransferStatus(manager.Client(), s.ID(), data.Attempt, false); err != nil {
			s.Log().WithField("subsystem", "transfer").
				WithField("status", false).
				WithError(err).
				Error("failed to set transfer status")
		}

		s.Events().Publish(server.TransferStatusEvent, "failure")
		if data.Attempt == "" {
			s.SetTransferring(false)
		}
	}

	// Ensure the server is offline. Sometimes a "No such container" error gets through
	// which means the server is already stopped. We can ignore that.
	if data.Attempt != "" || s.Environment.State() != environment.ProcessOfflineState {
		if err := s.Environment.WaitForStop(
			s.Context(),
			time.Second*15,
			false,
		); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such container") {
			if data.Attempt == "" {
				s.SetTransferring(false)
			} else {
				notifyPanelOfFailure()
			}
			middleware.CaptureAndAbort(c, errors.Wrap(err, "failed to stop server for transfer"))
			return
		}
	}

	// Create a new transfer instance for this server.
	trnsfr := transfer.New(context.Background(), s)
	trnsfr.Attempt = data.Attempt
	if !transfer.Outgoing().Add(trnsfr) {
		if data.Attempt == "" {
			s.SetTransferring(false)
		}
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "A transfer is already in progress for this server.",
		})
		return
	}

	go func() {
		defer transfer.Outgoing().Remove(trnsfr)

		if _, err := trnsfr.PushArchiveToTarget(data.URL, data.Token); err != nil {
			notifyPanelOfFailure()

			if err == context.Canceled {
				trnsfr.Log().Debug("canceled")
				trnsfr.SendMessage("Canceled.")
				return
			}

			trnsfr.Log().WithError(err).Error("failed to push archive to target")
			return
		}

		// DO NOT NOTIFY THE PANEL OF SUCCESS HERE. The only node that should send
		// a success status is the destination node.  When we send a failure status,
		// the panel will automatically cancel the transfer and attempt to reset
		// the server state on the destination node, we just need to make sure
		// we clean up our statuses for failure.

		trnsfr.Log().Debug("transfer complete")
	}()

	c.Status(http.StatusAccepted)
}

// deleteServerTransfer cancels an outgoing transfer for a server.
func deleteServerTransfer(c *gin.Context) {
	s := ExtractServer(c)

	if !s.IsTransferring() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "Server is not currently being transferred.",
		})
		return
	}

	trnsfr := transfer.Outgoing().Get(s.ID())
	if trnsfr == nil {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "Server is not currently being transferred.",
		})
		return
	}

	trnsfr.Cancel()

	c.Status(http.StatusAccepted)
}

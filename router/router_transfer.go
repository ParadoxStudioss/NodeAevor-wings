package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apex/log"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/remote"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/router/tokens"
	"github.com/pterodactyl/wings/server"
	"github.com/pterodactyl/wings/server/installer"
	"github.com/pterodactyl/wings/server/transfer"
	"github.com/pterodactyl/wings/server/transferguard"
)

// postTransfers .
func postTransfers(c *gin.Context) {
	auth := strings.SplitN(c.GetHeader("Authorization"), " ", 2)
	if len(auth) != 2 || auth[0] != "Bearer" {
		c.Header("WWW-Authenticate", "Bearer")
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "The required authorization headers were not present in the request.",
		})
		return
	}

	token := tokens.TransferPayload{}
	if err := tokens.ParseToken([]byte(auth[1]), &token); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	if !token.HasScope(tokens.ServerTransfer) || token.Denylisted() || !transferguard.ValidAttempt(token.TransferAttempt) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Forbidden."})
		return
	}
	middleware.ClearDeadlines(c)

	manager := middleware.ExtractManager(c)
	u, err := uuid.Parse(token.Subject)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	// Get or create a new transfer instance for this server.
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)
	// Only one request can send the server at a time.
	if transfer.Incoming().Get(u.String()) != nil {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "A transfer is already in progress for this server.",
		})
		return
	}

	var trnsfr *transfer.Transfer
	{
		// A server that already exists on this instance cannot be transferred to it.
		if _, ok := manager.Get(u.String()); ok {
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{
				"error": "A server with this identifier already exists on this instance.",
			})
			return
		}

		// A previous attempt may have left unregistered data. Never overwrite or remove it.
		if token.TransferAttempt != "" {
			if _, err := os.Lstat(filepath.Join(config.Get().System.Data, u.String())); !os.IsNotExist(err) {
				c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Destination data already exists or could not be inspected; operator review required."})
				return
			}
		}
		if token.TransferAttempt != "" {
			if err := transferguard.Begin(config.Get().System.RootDirectory, u.String(), token.TransferAttempt, "target"); err != nil {
				c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Existing or unavailable destination transfer journal; operator review required."})
				return
			}
		}
		// TODO: should this use the request context?
		trnsfr = transfer.New(c, nil)
		trnsfr.Attempt = token.TransferAttempt

		ctx, cancel = context.WithCancel(trnsfr.Context())
		defer cancel()

		i, err := installer.NewForTransfer(ctx, manager, installer.ServerDetails{
			UUID:              u.String(),
			StartOnCompletion: false,
		}, token.TransferAttempt)
		if err != nil {
			if token.TransferAttempt == "" {
				if err := notifyTransferStatus(manager.Client(), u.String(), token.TransferAttempt, false); err != nil {
					log.WithField("server", u.String()).WithField("status", false).WithError(err).Error("failed to set transfer status")
				}
			}
			middleware.CaptureAndAbort(c, err)
			return
		}

		i.Server().SetTransferring(true)
		if !manager.AddIfMissing(i.Server()) {
			i.Server().CleanupForDestroy()
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{
				"error": "A server with this identifier already exists on this instance.",
			})
			return
		}

		// We add the transfer to the list of transfers once we have a server instance to use.
		trnsfr.Server = i.Server()
		if !transfer.Incoming().Add(trnsfr) {
			manager.Remove(func(match *server.Server) bool { return match == i.Server() })
			i.Server().CleanupForDestroy()
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{
				"error": "A transfer is already in progress for this server.",
			})
			return
		}
	}

	// Any errors past this point (until the transfer is complete) will abort
	// the transfer.

	successful := false
	preserveUncertain := false
	defer func() {
		if preserveUncertain {
			transfer.Incoming().Remove(trnsfr)
			return
		}
		completeIncomingTransfer(manager, trnsfr, successful)
	}()

	mediaType, params, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil {
		trnsfr.Log().Debug("failed to parse content type header")
		middleware.CaptureAndAbort(c, err)
		return
	}

	if !strings.HasPrefix(mediaType, "multipart/") {
		trnsfr.Log().Debug("invalid content type")
		middleware.CaptureAndAbort(c, fmt.Errorf("invalid content type \"%s\", expected \"multipart/form-data\"", mediaType))
		return
	}

	// Used to calculate the hash of the file as it is being uploaded.
	h := sha256.New()

	// Used to read the file and checksum from the request body.
	mr := multipart.NewReader(c.Request.Body, params["boundary"])

	// Loop through the parts of the request body and process them.
	var (
		hasArchive       bool
		hasChecksum      bool
		checksumVerified bool
	)
	var parts transferguard.Parts
out:
	for {
		select {
		case <-ctx.Done():
			break out
		default:
			p, err := mr.NextPart()
			if err == io.EOF {
				break out
			}
			if err != nil {
				middleware.CaptureAndAbort(c, err)
				return
			}

			name := p.FormName()
			if !parts.Accept(name) {
				middleware.CaptureAndAbort(c, errors.New("duplicate or out-of-order transfer part"))
				return
			}
			switch name {
			case "archive":
				trnsfr.Log().Debug("received archive")

				if err := trnsfr.Server.EnsureDataDirectoryExists(); err != nil {
					middleware.CaptureAndAbort(c, err)
					return
				}

				tee := io.TeeReader(p, h)
				if err := trnsfr.Server.Filesystem().ExtractTransfer(ctx, tee); err != nil {
					middleware.CaptureAndAbort(c, err)
					return
				}

				hasArchive = true
			case "checksum":
				trnsfr.Log().Debug("received checksum")

				if !hasArchive {
					middleware.CaptureAndAbort(c, errors.New("archive must be sent before the checksum"))
					return
				}

				hasChecksum = true

				// A SHA-256 checksum is 64 hexadecimal characters.
				v, err := io.ReadAll(io.LimitReader(p, 128))
				if err != nil {
					middleware.CaptureAndAbort(c, err)
					return
				}

				expected := make([]byte, hex.DecodedLen(len(v)))
				n, err := hex.Decode(expected, v)
				if err != nil {
					middleware.CaptureAndAbort(c, err)
					return
				}
				actual := h.Sum(nil)

				trnsfr.Log().WithFields(log.Fields{
					"expected": hex.EncodeToString(expected),
					"actual":   hex.EncodeToString(actual),
				}).Debug("checksums")

				if !bytes.Equal(expected[:n], actual) {
					middleware.CaptureAndAbort(c, errors.New("checksums don't match"))
					return
				}

				trnsfr.Log().Debug("checksums match")
				checksumVerified = true
			default:
				continue
			}
		}
	}

	if ctx.Err() != nil {
		middleware.CaptureAndAbort(c, ctx.Err())
		return
	}
	if !hasArchive || !hasChecksum {
		middleware.CaptureAndAbort(c, errors.New("missing archive or checksum"))
		return
	}

	if !checksumVerified {
		middleware.CaptureAndAbort(c, errors.New("checksums don't match"))
		return
	}

	// Transfer is almost complete, we just want to ensure the environment is
	// configured correctly.  We might want to not fail the transfer at this
	// stage, but we will just to be safe.

	// Ensure the server environment gets configured.
	if err := trnsfr.Server.CreateEnvironment(); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	// Changing this causes us to notify the panel about a successful transfer,
	// rather than failing the transfer like we do by default.
	if trnsfr.Attempt != "" {
		if err := transferguard.Verified(config.Get().System.RootDirectory, trnsfr.Server.ID(), trnsfr.Attempt); err != nil {
			// Do not remove verified data or notify Panel if journal persistence is uncertain.
			preserveUncertain = true
			middleware.CaptureAndAbort(c, err)
			return
		}
	}
	successful = true

	// The rest of the logic for ensuring the server is unlocked and everything
	// is handled in the deferred function above.
	trnsfr.Log().Debug("done!")
}

// completeIncomingTransfer finishes receiving a transfer, telling the Panel
// whether it was successful. If it was not, everything that was received is
// removed, since the server still exists on the node it was being transferred
// from.
func completeIncomingTransfer(manager *server.Manager, trnsfr *transfer.Transfer, successful bool) {
	// Remove the transfer from the list of incoming transfers.
	transfer.Incoming().Remove(trnsfr)

	cleanupOK := true
	if !successful {
		trnsfr.Server.Events().Publish(server.TransferStatusEvent, "failure")
		manager.Remove(func(match *server.Server) bool {
			return match == trnsfr.Server
		})
		trnsfr.Server.CleanupForDestroy()
		if err := trnsfr.Server.Environment.Destroy(); err != nil {
			cleanupOK = false
			trnsfr.Log().WithError(err).Warn("failed to remove server environment")
		}
		if err := os.RemoveAll(trnsfr.Server.Filesystem().Path()); err != nil && !os.IsNotExist(err) {
			cleanupOK = false
			trnsfr.Log().WithError(err).Warn("failed to delete local server files")
		}
	}

	if !successful && !cleanupOK && trnsfr.Attempt != "" {
		return
	}
	if successful && trnsfr.Attempt != "" {
		p, e := transferguard.Path(config.Get().System.RootDirectory, trnsfr.Server.ID())
		if e != nil {
			return
		}
		r, e := transferguard.Read(p)
		if e != nil || r.Attempt != trnsfr.Attempt || r.Side != "target" || r.State != "verified" {
			return
		}
	}
	err := notifyTransferStatus(manager.Client(), trnsfr.Server.ID(), trnsfr.Attempt, successful)
	if err == nil && trnsfr.Attempt != "" {
		err = transferguard.Acknowledge(config.Get().System.RootDirectory, trnsfr.Server.ID(), trnsfr.Attempt, successful)
	}
	if err != nil {
		trnsfr.Log().WithField("status", successful).WithError(err).Error("failed to set transfer status on panel")
		if successful && trnsfr.Attempt != "" {
			go retryVerifiedTransfer(manager, trnsfr)
		}
	}
	if successful && transferguard.MayUnlock(trnsfr.Attempt, err == nil) {
		trnsfr.Server.SetTransferring(false)
		trnsfr.Server.Events().Publish(server.TransferStatusEvent, "success")
	}
}

// Retries only the idempotent terminal callback for already verified local data.
// Never restarts a transfer, changes files, or unlocks without the exact acknowledgement.
func retryVerifiedTransfer(manager *server.Manager, t *transfer.Transfer) {
	for _, delay := range []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second} {
		timer := time.NewTimer(delay)
		select {
		case <-t.Server.Context().Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		p, e := transferguard.Path(config.Get().System.RootDirectory, t.Server.ID())
		if e != nil {
			return
		}
		r, e := transferguard.Read(p)
		if e != nil || r.Attempt != t.Attempt || r.Side != "target" || r.State != "verified" {
			return
		}
		if e = notifyTransferStatus(manager.Client(), t.Server.ID(), t.Attempt, true); e != nil {
			continue
		}
		if e = transferguard.Acknowledge(config.Get().System.RootDirectory, t.Server.ID(), t.Attempt, true); e != nil {
			return
		}
		t.Server.SetTransferring(false)
		t.Server.Events().Publish(server.TransferStatusEvent, "success")
		return
	}
}

func notifyTransferStatus(client remote.Client, id, attempt string, success bool) error {
	if attempt == "" {
		return client.SetTransferStatus(context.Background(), id, success)
	}
	correlated, ok := client.(remote.CorrelatedTransferClient)
	if !ok {
		return errors.New("correlated transfer callback unsupported")
	}
	return correlated.SetCorrelatedTransferStatus(context.Background(), id, attempt, success)
}

// deleteTransfer cancels an incoming transfer for a server.
func deleteTransfer(c *gin.Context) {
	trnsfr := transfer.Incoming().Get(c.Param("server"))
	if trnsfr == nil {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "Server is not currently being transferred.",
		})
		return
	}

	trnsfr.Cancel()

	c.Status(http.StatusAccepted)
}

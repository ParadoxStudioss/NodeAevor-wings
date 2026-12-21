package router

import (
	"github.com/gin-gonic/gin"
	"github.com/pterodactyl/wings/server"
	"net/http"
)

func enterMinecraftActivity(c *gin.Context, s *server.Server) (func(), bool) {
	release, err := s.EnterMinecraftActivity()
	if err != nil {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Server maintenance admission is blocked."})
		return nil, false
	}
	return release, true
}

package stage17lease

import (
	"errors"
	"regexp"
	"strings"
)

// RuntimePatch carries only reviewed, public egg version/build values. It cannot
// replace the egg, startup command, allocation, secret environment, or mounts.
type RuntimeVariable struct {
	Name   string `json:"name"`
	Before string `json:"before"`
	After  string `json:"after"`
}
type RuntimePatch struct {
	PreviousGame  string            `json:"previous_game"`
	PreviousImage string            `json:"previous_image"`
	Variables     []RuntimeVariable `json:"variables"`
}

var runtimeName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var runtimeValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]{0,119}$`)

func floating(v string) bool {
	switch strings.ToLower(v) {
	case "latest", "recommended", "stable":
		return true
	}
	return false
}
func (p RuntimePatch) Valid() bool {
	if !gameVersion.MatchString(p.PreviousGame) || !immutableImage.MatchString(p.PreviousImage) || len(p.Variables) == 0 || len(p.Variables) > 3 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range p.Variables {
		allowed := map[string]bool{"MINECRAFT_VERSION": true, "MC_VERSION": true, "SERVER_VERSION": true, "PAPER_VERSION": true, "PURPUR_VERSION": true, "VERSION": true, "BUILD_NUMBER": true, "PAPER_BUILD": true, "PURPUR_BUILD": true, "BUILD": true, "LOADER_VERSION": true, "FABRIC_VERSION": true, "FABRIC_LOADER_VERSION": true, "QUILT_VERSION": true, "QUILT_LOADER_VERSION": true, "FORGE_VERSION": true, "NEOFORGE_VERSION": true}
		if !runtimeName.MatchString(v.Name) || !allowed[v.Name] || !runtimeValue.MatchString(v.Before) || !runtimeValue.MatchString(v.After) || seen[v.Name] || floating(v.Before) || floating(v.After) {
			return false
		}
		seen[v.Name] = true
	}
	return true
}

// Apply clones the map. Every selected value must match the reviewed original.
func (p RuntimePatch) Apply(env map[string]interface{}) (map[string]interface{}, error) {
	if !p.Valid() {
		return nil, errors.New("invalid runtime patch")
	}
	result := make(map[string]interface{}, len(env))
	for k, v := range env {
		result[k] = v
	}
	for _, v := range p.Variables {
		if old, ok := env[v.Name].(string); !ok || old != v.Before {
			return nil, errors.New("runtime variable changed")
		}
		result[v.Name] = v.After
	}
	return result, nil
}

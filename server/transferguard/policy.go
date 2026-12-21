package transferguard

import "regexp"

var attemptPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func ValidAttempt(attempt string) bool { return attempt == "" || attemptPattern.MatchString(attempt) }

// A correlated transfer may only become runnable after the authoritative Panel acknowledges it.
func MayUnlock(attempt string, acknowledged bool) bool { return attempt == "" || acknowledged }

// Archive and checksum must each occur exactly once, in order.
type Parts struct{ Archive, Checksum bool }

func (p *Parts) Accept(name string) bool {
	switch name {
	case "archive":
		if p.Archive || p.Checksum {
			return false
		}
		p.Archive = true
	case "checksum":
		if !p.Archive || p.Checksum {
			return false
		}
		p.Checksum = true
	}
	return true
}

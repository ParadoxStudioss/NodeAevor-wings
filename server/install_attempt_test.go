package server

import (
	"strings"
	"testing"
)

func TestInstallAttemptValidation(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("a", 32), "0123456789abcdef0123456789abcdef"} {
		if !ValidInstallAttempt(s) {
			t.Fatalf("valid attempt rejected %q", s)
		}
	}
	for _, s := range []string{strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("A", 32), strings.Repeat("g", 32), "/../../", strings.Repeat("0", 31) + "\n"} {
		if ValidInstallAttempt(s) {
			t.Fatalf("invalid attempt accepted %q", s)
		}
	}
}

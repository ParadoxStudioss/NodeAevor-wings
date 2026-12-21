package transferguard

import (
	"strings"
	"testing"
)

func TestAttempt(t *testing.T) {
	for _, a := range []string{"", strings.Repeat("a", 32), strings.Repeat("0", 32)} {
		if !ValidAttempt(a) {
			t.Fatalf("valid attempt rejected %q", a)
		}
	}
	for _, a := range []string{"x", strings.Repeat("A", 32), strings.Repeat("g", 32), strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("a", 32) + "\n"} {
		if ValidAttempt(a) {
			t.Fatalf("invalid attempt accepted %q", a)
		}
	}
}
func TestUnlock(t *testing.T) {
	a := strings.Repeat("b", 32)
	for _, tc := range []struct {
		name, attempt string
		ack, want     bool
	}{{"legacy", "", false, true}, {"paired failed", a, false, false}, {"paired acknowledged", a, true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			if MayUnlock(tc.attempt, tc.ack) != tc.want {
				t.Fatal("wrong unlock decision")
			}
		})
	}
}
func TestParts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parts []string
		want  bool
	}{{"valid", []string{"archive", "checksum"}, true}, {"duplicate archive", []string{"archive", "archive", "checksum"}, false}, {"checksum before archive", []string{"checksum", "archive"}, false}, {"duplicate checksum", []string{"archive", "checksum", "checksum"}, false}, {"archive after checksum", []string{"archive", "checksum", "archive"}, false}, {"unknown metadata", []string{"meta", "archive", "checksum"}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var p Parts
			ok := true
			for _, part := range tc.parts {
				if !p.Accept(part) {
					ok = false
					break
				}
			}
			if ok != tc.want {
				t.Fatal("unexpected part acceptance")
			}
		})
	}
}

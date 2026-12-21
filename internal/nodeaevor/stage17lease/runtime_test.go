package stage17lease

import (
	"strings"
	"testing"
)

func TestRuntimePatch(t *testing.T) {
	p := RuntimePatch{"1.21.1", "registry.example/java@sha256:" + strings.Repeat("a", 64), []RuntimeVariable{{"MINECRAFT_VERSION", "1.21.1", "1.21.2"}}}
	old := map[string]interface{}{"MINECRAFT_VERSION": "1.21.1", "SECRET": "private"}
	got, e := p.Apply(old)
	if e != nil || got["MINECRAFT_VERSION"] != "1.21.2" || got["SECRET"] != "private" || old["MINECRAFT_VERSION"] != "1.21.1" {
		t.Fatal("wrong patch")
	}
	for _, v := range []RuntimeVariable{{"SECRET", "private", "new"}, {"MINECRAFT_VERSION", "1.21.1", "latest"}, {"MINECRAFT_VERSION", "1.20.1", "1.21.2"}} {
		bad := p
		bad.Variables = []RuntimeVariable{v}
		if _, e = bad.Apply(old); e == nil {
			t.Fatal("unsafe patch accepted")
		}
	}
}
func TestRuntimeFinalizationGate(t *testing.T) {
	r := Cutover{Runtime: &RuntimePatch{}, Phase: "healthy"}
	if e := FinishLive(t.TempDir(), r); e == nil || e.Error() != "authoritative runtime commit required" {
		t.Fatal("uncommitted runtime escaped fence")
	}
}

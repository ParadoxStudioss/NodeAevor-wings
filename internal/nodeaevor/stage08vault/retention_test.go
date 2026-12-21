package stage08vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRetentionSweep(t *testing.T) {
	ctx := context.Background()
	v, _ := fixture(t, 16<<20)
	capture(t, v, "aold", "", false, []byte("old"))
	capture(t, v, "blocked", "", true, []byte("locked"))
	capture(t, v, "cparent", "", false, []byte("parent"))
	capture(t, v, "dchild", "cparent", false, []byte("child"))
	capture(t, v, "znew", "", false, []byte("new"))
	ids, err := v.SweepRetention(ctx, 1, 1)
	if err != nil || len(ids) != 1 {
		t.Fatalf("%v %v", ids, err)
	}
	// Newest, locked and original parent remain verifiable after a bounded sweep.
	for _, id := range []string{"znew", "blocked", "cparent"} {
		if _, err = v.Verify(ctx, id); err != nil {
			t.Fatal(id, err)
		}
	}
	if _, err = v.SweepRetention(ctx, 0, 1); err == nil {
		t.Fatal("zero keep accepted")
	}
	if _, err = v.SweepRetention(ctx, 1, 33); err == nil {
		t.Fatal("unbounded sweep accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = v.SweepRetention(cancelled, 1, 1); err == nil {
		t.Fatal("cancelled sweep accepted")
	}
}
func TestRetentionSweepTamperedSurvivor(t *testing.T) {
	ctx := context.Background()
	v, _ := fixture(t, 16<<20)
	capture(t, v, "aold", "", false, []byte("old"))
	newest := capture(t, v, "znew", "", false, []byte("new"))
	p := filepath.Join(v.root, "chunks", newest.Manifest.Chunks[0].ID)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err = os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(p, 0400); err != nil {
		t.Fatal(err)
	}
	ids, err := v.SweepRetention(ctx, 1, 8)
	if err == nil || len(ids) != 0 {
		t.Fatal("deleted despite corruption", ids, err)
	}
	if _, err = v.Verify(ctx, "aold"); err != nil {
		t.Fatal("old backup lost", err)
	}
}

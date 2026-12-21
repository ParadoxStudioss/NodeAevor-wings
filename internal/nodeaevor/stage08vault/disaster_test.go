package stage08vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDisasterRecoveryPackageAndTree(t *testing.T) {
	ctx := context.Background()
	v, key := fixture(t, 16<<20)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	db := []byte("CREATE TABLE fixture (id INT);\nINSERT INTO fixture VALUES (1);\n")
	env := []byte("APP_KEY=synthetic-secret-fixture\n")
	dbPath := filepath.Join(dir, "dump")
	envPath := filepath.Join(dir, "env")
	keyPath := filepath.Join(dir, "vault-key")
	for p, b := range map[string][]byte{dbPath: db, envPath: env, keyPath: key} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	inputs := []DRInput{{"database.sql", dbPath, sum(db)}, {"panel.env", envPath, sum(env)}}
	got, err := v.CaptureDisasterRecovery(ctx, "dr", "", inputs, keyPath)
	if err != nil || !got.Manifest.Locked {
		t.Fatal(got, err)
	}
	pack := filepath.Join(dir, "dr.pack")
	receipt, err := v.Pack(ctx, "dr", pack)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot := filepath.Join(dir, "replica")
	os.Mkdir(otherRoot, 0700)
	other, err := Open(otherRoot, key, 4*chunkSize, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(pack)
	if err != nil {
		t.Fatal(err)
	}
	err = other.ImportPack(ctx, "dr", f, receipt.Size, receipt.SHA256)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "restored")
	tree, err := other.RestoreTree(ctx, "dr", dst, 1<<20)
	if err != nil || !tree.Complete || tree.Files != 2 || tree.Bytes != int64(len(db)+len(env)) {
		t.Fatal(tree, err)
	}
	for role, want := range map[string][]byte{"database.sql": db, "panel.env": env} {
		b, e := os.ReadFile(filepath.Join(dst, "data", role))
		if e != nil || !bytes.Equal(b, want) {
			t.Fatal(role, e)
		}
	}
	if _, err = other.RestoreTree(ctx, "dr", dst, 1<<20); err == nil {
		t.Fatal("overwrote tree")
	}
	if _, err = other.RestoreTree(ctx, "dr", filepath.Join(dir, "tiny"), 10); err == nil {
		t.Fatal("expansion limit ignored")
	}
	if _, err = os.Stat(filepath.Join(dir, "tiny")); !os.IsNotExist(err) {
		t.Fatal("failed extraction left directory")
	}
	for _, tc := range []struct {
		name   string
		inputs []DRInput
	}{{"wrong-hash", []DRInput{{"database.sql", dbPath, sum(env)}, inputs[1]}}, {"missing-db", inputs[1:]}, {"key-input", []DRInput{{"database.sql", keyPath, sum(key)}, inputs[1]}}, {"path-role", append(append([]DRInput{}, inputs...), DRInput{"panel-config/../evil", keyPath, sum(key)})}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := v.CaptureDisasterRecovery(ctx, tc.name, "", tc.inputs, keyPath); e == nil {
				t.Fatal("invalid DR capture")
			}
			if _, e := v.Verify(ctx, tc.name); e == nil {
				t.Fatal("manifest published")
			}
		})
	}
}
func TestRestoreTreeRejectsSpecialAndCollidingPaths(t *testing.T) {
	ctx := context.Background()
	v, _ := fixture(t, 16<<20)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	for i, headers := range [][]*tar.Header{
		{{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/etc"}},
		{{Name: "a", Typeflag: tar.TypeReg, Size: 1}, {Name: "a/b", Typeflag: tar.TypeReg, Size: 1}},
		{{Name: "../escape", Typeflag: tar.TypeReg, Size: 1}},
	} {
		var b bytes.Buffer
		g := gzip.NewWriter(&b)
		tw := tar.NewWriter(g)
		for _, h := range headers {
			if e := tw.WriteHeader(h); e != nil {
				t.Fatal(e)
			}
			if h.Size > 0 {
				tw.Write([]byte("x"))
			}
		}
		tw.Close()
		g.Close()
		id := []string{"link", "collision", "traversal"}[i]
		capture(t, v, id, "", true, b.Bytes())
		target := filepath.Join(dir, id)
		if _, e := v.RestoreTree(ctx, id, target, 1<<20); e == nil {
			t.Fatal("accepted unsafe archive", id)
		}
		if _, e := os.Stat(target); !os.IsNotExist(e) {
			t.Fatal("unsafe partial output", id)
		}
	}
}

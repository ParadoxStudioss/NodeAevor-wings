package stage17lease

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Python fixture exercises Linux renameat2 (no fallback to sequential renames).
func testExchange(a, b string) error {
	return exec.Command("python3", "-c", `import ctypes,os,sys
f=ctypes.CDLL(None,use_errno=True).renameat2
if f(-100,os.fsencode(sys.argv[1]),-100,os.fsencode(sys.argv[2]),2):raise OSError(ctypes.get_errno(),"exchange")`, a, b).Run()
}
func cutoverFixture(t *testing.T) (string, string, string, Cutover) {
	t.Helper()
	root := t.TempDir()
	live, stage := filepath.Join(root, "live"), filepath.Join(root, "stage")
	for _, p := range []string{live, stage} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for p, v := range map[string]string{live: "old world", stage: "new world"} {
		if e := os.WriteFile(filepath.Join(p, "level.dat"), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	prep, plan := strings.Repeat("a", 32), strings.Repeat("b", 64)
	job, e := Begin(root, server, prep, plan)
	if e != nil {
		t.Fatal(e)
	}
	res, e := Capture(context.Background(), live, job, 1024)
	if e != nil {
		t.Fatal(e)
	}
	receipt := Receipt{Server: server, Attempt: prep, Plan: plan, State: "snapshot_ready", Observed: time.Now().Unix(), ArchiveSHA256: res.ArchiveSHA256, InventorySHA256: res.InventorySHA256, ArchiveBytes: res.ArchiveBytes}
	if e = Finish(root, receipt); e != nil {
		t.Fatal(e)
	}
	after, e := Inventory(context.Background(), stage)
	if e != nil {
		t.Fatal(e)
	}
	r := Cutover{Server: server, Attempt: strings.Repeat("c", 32), Plan: plan, Preparation: prep, Before: res.InventorySHA256, After: after, Game: "1.21.1", Image: "java@sha256:" + strings.Repeat("a", 64), ConfigSHA: strings.Repeat("d", 64), Phase: "reserved", Observed: time.Now().Unix()}
	if e = BeginLive(root, r); e != nil {
		t.Fatal(e)
	}
	return root, live, stage, r
}
func TestLiveCutover(t *testing.T) {
	for _, kind := range []string{"healthy", "bad_health", "stale_snapshot", "tampered_backup", "ambiguous_exchange", "stop_uncertain", "restart_after_swap", "restart_after_rollback", "wrong_owner", "players_observed", "terminal_fenced"} {
		t.Run(kind, func(t *testing.T) {
			root, live, stage, r := cutoverFixture(t)
			ctx := context.Background()
			stop := func(context.Context) error { return nil }
			ops := CutoverOps{Stop: stop, Boot: func(context.Context) error { return nil }, Health: stop, Exchange: testExchange}
			var e error
			switch kind {
			case "healthy":
				e = RunCutover(ctx, root, live, stage, &r, ops)
				if e != nil || r.Phase != "healthy" {
					t.Fatal(r, e)
				}
				if e = FinishLive(root, r); e != nil {
					t.Fatal(e)
				}
				if _, e = LiveActive(root, server); !errors.Is(e, os.ErrNotExist) {
					t.Fatal(e)
				}
				if e = BeginLive(root, Cutover{Server: r.Server, Attempt: r.Attempt, Plan: r.Plan, Preparation: r.Preparation, Before: r.Before, After: r.After, Game: r.Game, Image: r.Image, ConfigSHA: strings.Repeat("d", 64), Phase: "reserved", Observed: time.Now().Unix()}); e == nil {
					t.Fatal("replay")
				}
				return
			case "bad_health":
				ops.Health = func(context.Context) error {
					os.WriteFile(filepath.Join(live, "level.dat"), []byte("failed new world"), 0600)
					return errors.New("unhealthy")
				}
				e = RunCutover(ctx, root, live, stage, &r, ops)
				if e != nil || r.Phase != "rolled_back" {
					t.Fatal(r, e)
				}
				data, _ := os.ReadFile(filepath.Join(stage, "level.dat"))
				if string(data) != "failed new world" {
					t.Fatal("failed world not retained")
				}
			case "stale_snapshot":
				os.WriteFile(filepath.Join(live, "level.dat"), []byte("changed"), 0600)
				if e = RunCutover(ctx, root, live, stage, &r, ops); e == nil || r.Phase != "reserved" {
					t.Fatal(r, e)
				}
				if e = RollbackCutover(ctx, root, live, stage, &r, ops); e != nil || r.Phase != "aborted" {
					t.Fatal(r, e)
				}
				return
			case "tampered_backup":
				os.WriteFile(filepath.Join(root, "nodeaevor-minecraft-prepare", server, r.Preparation, "snapshot.tar"), []byte("tamper"), 0600)
				if e = RunCutover(ctx, root, live, stage, &r, ops); e == nil || r.Phase != "reserved" {
					t.Fatal(r, e)
				}
				return
			case "ambiguous_exchange":
				ops.Exchange = func(a, b string) error {
					if e := testExchange(a, b); e != nil {
						return e
					}
					return errors.New("interrupted")
				}
				if e = RunCutover(ctx, root, live, stage, &r, ops); e == nil || r.Phase != "swap_pending" {
					t.Fatal(r, e)
				}
				ops.Exchange = testExchange
				r, e = LiveActive(root, server)
				if e != nil {
					t.Fatal(e)
				}
				if e = RollbackCutover(ctx, root, live, stage, &r, ops); e != nil || r.Phase != "rolled_back" {
					t.Fatal(r, e)
				}
			case "stop_uncertain":
				ops.Health = func(context.Context) error {
					ops.Stop = func(context.Context) error { return errors.New("unknown") }
					return errors.New("failure")
				}
				calls := 0
				ops.Stop = func(context.Context) error {
					calls++
					if calls > 1 {
						return errors.New("unknown stop")
					}
					return nil
				}
				if e = RunCutover(ctx, root, live, stage, &r, ops); e == nil || r.Phase != "booting" {
					t.Fatal(r, e)
				}
				return
			case "restart_after_swap":
				if e = advance(root, &r, "swap_pending"); e != nil {
					t.Fatal(e)
				}
				if e = testExchange(live, stage); e != nil {
					t.Fatal(e)
				}
				r, e = LiveActive(root, server)
				if e != nil {
					t.Fatal(e)
				}
				if e = RollbackCutover(ctx, root, live, stage, &r, ops); e != nil || r.Phase != "rolled_back" {
					t.Fatal(r, e)
				}
			case "restart_after_rollback":
				if e = advance(root, &r, "rollback_pending"); e != nil {
					t.Fatal(e)
				}
				if e = RollbackCutover(ctx, root, live, stage, &r, ops); e != nil || r.Phase != "rolled_back" {
					t.Fatal(r, e)
				}
			case "players_observed":
				ops.Health = func(context.Context) error { return ErrUnsafeRollback }
				if e = RunCutover(ctx, root, live, stage, &r, ops); !errors.Is(e, ErrUnsafeRollback) || r.Phase != "review_required" {
					t.Fatal(r, e)
				}
				return
			case "terminal_fenced":
				if e = RunCutover(ctx, root, live, stage, &r, ops); e != nil {
					t.Fatal(e)
				}
				obs, e := ObserveLive(root, server, r.Attempt)
				if e != nil || !obs.Fenced || obs.Phase != "healthy" {
					t.Fatal(obs, e)
				}
				if e = FinishLive(root, r); e != nil {
					t.Fatal(e)
				}
				obs, e = ObserveLive(root, server, r.Attempt)
				if e != nil || obs.Fenced || obs.Phase != "healthy" {
					t.Fatal(obs, e)
				}
				return
			case "wrong_owner":
				r.Plan = strings.Repeat("d", 64)
				if e = RunCutover(ctx, root, live, stage, &r, ops); e == nil {
					t.Fatal("wrong owner")
				}
				return
			}
			h, e := Inventory(ctx, live)
			if e != nil || h != r.Before {
				t.Fatal("original not restored", h, e)
			}
		})
	}
}

// Exercise the actual Go snapshot -> detached operator review -> same-device
// Python staging bridge. The staged digest must agree with the Go scanner.
func TestLiveStageBridge(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	live := filepath.Join(data, server)
	if e := os.Mkdir(live, 0700); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"world", "config"} {
		if e := os.Mkdir(filepath.Join(live, n), 0750); e != nil {
			t.Fatal(e)
		}
	}
	for n, v := range map[string]string{"world/level.dat": "original world", "server.jar": "old jar", "config/a&é.txt": "configuration"} {
		p := filepath.Join(live, n)
		if e := os.WriteFile(p, []byte(v), 0640); e != nil {
			t.Fatal(e)
		}
		stamp := time.Unix(1740000000, 123456789)
		if e := os.Chtimes(p, stamp, stamp); e != nil {
			t.Fatal(e)
		}
	}
	prep, plan, attempt := strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 32)
	job, e := Begin(root, server, prep, plan)
	if e != nil {
		t.Fatal(e)
	}
	res, e := Capture(context.Background(), live, job, 1024)
	if e != nil {
		t.Fatal(e)
	}
	if e = Finish(root, Receipt{Server: server, Attempt: prep, Plan: plan, State: "snapshot_ready", Observed: time.Now().Unix(), ArchiveSHA256: res.ArchiveSHA256, InventorySHA256: res.InventorySHA256, ArchiveBytes: res.ArchiveBytes}); e != nil {
		t.Fatal(e)
	}
	script := `import sys,os,shutil,json,time
from pathlib import Path
sys.path.insert(0,str(Path.cwd().parents[2]/'tools/nodeaevor/stage17'))
import candidate as c,live_stage as l
root,data,server,prep,plan,attempt=map(str,sys.argv[1:]);job=Path(root)/'review';job.mkdir(mode=0o700)
source=Path(data)/server
for name in ['rollback','candidate']:shutil.copytree(source,job/name)
(job/'candidate'/'server.jar').write_bytes(b'new jar')
before=c.inventory(job/'rollback')['sha256'];after=c.inventory(job/'candidate')['sha256'];(job/'state.json').write_text(json.dumps({'server_uuid':server,'state':'candidate_ready_not_installed','live_dispatch':False,'plan_digest':plan,'snapshot_sha256':before,'rollback_sha256':before,'candidate_sha256':after,'changed_paths':['server.jar']}))
print(json.dumps(l.stage(Path(root),Path(data),server,prep,attempt,job,b'a'*32,int(time.time()))))`
	raw, e := exec.Command("python3", "-c", script, root, data, server, prep, plan, attempt).CombinedOutput()
	if e != nil {
		t.Fatal(string(raw), e)
	}
	var outer struct {
		Body      string `json:"body"`
		Signature string `json:"hmac_sha256"`
	}
	if e = json.Unmarshal(raw, &outer); e != nil {
		t.Fatal(string(raw), e)
	}
	body, e := base64.StdEncoding.DecodeString(outer.Body)
	if e != nil {
		t.Fatal(e)
	}
	mac := hmac.New(sha256.New, []byte(strings.Repeat("a", 32)))
	mac.Write(body)
	if hex.EncodeToString(mac.Sum(nil)) != outer.Signature {
		t.Fatal("signature mismatch")
	}
	var proof struct{ Before, After string }
	if e = json.Unmarshal(body, &proof); e != nil {
		t.Fatal(e)
	}
	stage, e := StagedPath(data, server, attempt)
	if e != nil {
		t.Fatal(e)
	}
	actual, e := Inventory(context.Background(), stage)
	if e != nil || actual != proof.After || proof.Before != res.InventorySHA256 {
		t.Fatal(actual, proof, e)
	}
	original, e := Inventory(context.Background(), live)
	if e != nil || original != res.InventorySHA256 {
		t.Fatal("live source changed")
	}
	v, _ := os.ReadFile(filepath.Join(stage, "world", "level.dat"))
	if string(v) != "original world" {
		t.Fatal("world changed")
	}
}

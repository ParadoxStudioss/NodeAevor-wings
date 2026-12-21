package stage17lease

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutomaticStageBridge(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	live := filepath.Join(data, server)
	work := filepath.Join(root, "work")
	for _, p := range []string{data, live, work, filepath.Join(live, "world")} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for name, value := range map[string]string{"server.jar": "old jar", "world/level.dat": "original world"} {
		if e := os.WriteFile(filepath.Join(live, name), []byte(value), 0640); e != nil {
			t.Fatal(e)
		}
	}
	prep, plan, attempt := strings.Repeat("d", 32), strings.Repeat("e", 64), strings.Repeat("f", 32)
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
	script := `import sys,json,time,base64,hashlib,hmac
from pathlib import Path
sys.path.insert(0,str(Path.cwd().parents[2]/'tools/nodeaevor/stage17'))
import automatic_update as a
root,data,work,server,prep,plan,attempt,inventory=sys.argv[1:];now=int(time.time());key=b'a'*32;pin=hashlib.sha256(b'new jar').hexdigest();image='registry.example/java@sha256:'+'a'*64
contract={'schema':1,'expires':now+300,'plan_digest':plan,'action':'version','target':{'family':'vanilla','game':'1.21.2','kind':'server','checksum':{'algorithm':'sha256','value':pin}},'current':{'family':'vanilla','game':'1.21.1','image':image},'runtime':{'image':image},'paths':[],'content':[]}
r={'schema':1,'purpose':'automatic-stage-v1','server_uuid':server,'preparation':prep,'attempt':attempt,'inventory_sha256':inventory,'issued':now,'expires':now+120,'previous':None,'contract':contract};b=json.dumps(r).encode();outer={'body':base64.b64encode(b).decode(),'hmac_sha256':hmac.new(key,b,hashlib.sha256).hexdigest()}
def fetch(contract,cache): (cache/('sha256-'+pin)).write_bytes(b'new jar')
print(json.dumps(a.stage(outer,key,Path(root),Path(data),Path(work),fetch=fetch)))
`
	raw, e := exec.Command("python3", "-c", script, root, data, work, server, prep, plan, attempt, res.InventorySHA256).CombinedOutput()
	if e != nil {
		t.Fatal(string(raw), e)
	}
	var outer struct {
		Body string `json:"body"`
	}
	if e = json.Unmarshal(raw, &outer); e != nil {
		t.Fatal(string(raw), e)
	}
	body, e := base64.StdEncoding.DecodeString(outer.Body)
	if e != nil {
		t.Fatal(e)
	}
	var receipt struct{ Before, After string }
	if e = json.Unmarshal(body, &receipt); e != nil {
		t.Fatal(e)
	}
	staged, e := StagedPath(data, server, attempt)
	if e != nil {
		t.Fatal(e)
	}
	h, e := Inventory(context.Background(), staged)
	if e != nil || h != receipt.After || receipt.Before != res.InventorySHA256 {
		t.Fatal("wrong stage digest", h, e)
	}
	jar, e := os.ReadFile(filepath.Join(staged, "server.jar"))
	if e != nil || string(jar) != "new jar" {
		t.Fatal("candidate jar mismatch")
	}
	original, _ := os.ReadFile(filepath.Join(live, "server.jar"))
	if string(original) != "old jar" {
		t.Fatal("original changed")
	}
}

package stage06archive
import ("os";"path/filepath";"strings";"testing")
func TestArchive(t *testing.T) {
    root:=t.TempDir()
    id:="12345678-1234-1234-1234-123456789abc"
    r:=Record{At:"2026-12-22T00:00:00Z",Text:"line\nsecond",Dropped:2}
    if !appendRecord(root,id,r){t.Fatal("write failed")}
    file:=filepath.Join(root,"nodeaevor-console-archive",id,"current.jsonl")
    data,e:=os.ReadFile(file)
    if e!=nil||!strings.Contains(string(data),`"dropped_before":2`){t.Fatal("bad record")}
    if e=os.WriteFile(file,make([]byte,maxSegment),0600);e!=nil{t.Fatal(e)}
    if !appendRecord(root,id,r){t.Fatal("rotation failed")}
    prior:=filepath.Join(filepath.Dir(file),"previous.jsonl")
    if st,e:=os.Stat(prior);e!=nil||st.Size()!=maxSegment{t.Fatal("rotation missing")}
    if appendRecord(root,"../bad",r){t.Fatal("traversal accepted")}
}

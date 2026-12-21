// Package stage06archive retains a best-effort, bounded operator-side console archive.
package stage06archive

import (
    "encoding/json"
    "os"
    "path/filepath"
    "regexp"
    "strings"
    "sync"
    "time"
)

const maxSegment = 4*1024*1024
const maxLine = 8192
var validID=regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
type item struct { root,id string; record Record }
type Record struct {
    At string `json:"at"`
    Text string `json:"text"`
    Truncated bool `json:"truncated,omitempty"`
    Dropped uint64 `json:"dropped_before,omitempty"`
}
var once sync.Once
var allowed map[string]bool
var queue chan item
var mu sync.Mutex
var dropped=map[string]uint64{}

func initialize() {
    allowed=map[string]bool{}
    raw:=os.Getenv("NODEAEVOR_CONSOLE_ARCHIVE_SERVERS")
    if len(raw)>2500 {return}
    for _,id:=range strings.Split(raw,",") {
        id=strings.TrimSpace(id)
        if validID.MatchString(id) {allowed[id]=true}
        if len(allowed)>64 {allowed=map[string]bool{};return}
    }
    if len(allowed)==0 {return}
    queue=make(chan item,256)
    go func(){
        for value:=range queue {
            if !appendRecord(value.root,value.id,value.record) {
                mu.Lock()
                dropped[value.id]+=1+value.record.Dropped
                mu.Unlock()
            }
        }
    }()
}

// Copy the callback buffer before returning. Never block console processing on disk.
func Observe(root,id string,line []byte) {
    once.Do(initialize)
    if !allowed[id]||!filepath.IsAbs(root) {return}
    truncated:=len(line)>maxLine
    if truncated {line=line[:maxLine]}
    mu.Lock()
    defer mu.Unlock()
    value:=item{root,id,Record{At:time.Now().UTC().Format(time.RFC3339Nano),Text:string(line),Truncated:truncated,Dropped:dropped[id]}}
    select {
    case queue<-value: dropped[id]=0
    default: dropped[id]++
    }
}

func privateDir(path string)bool {
    err:=os.Mkdir(path,0700)
    if err!=nil&&!os.IsExist(err){return false}
    st,err:=os.Lstat(path)
    return err==nil&&st.IsDir()&&st.Mode().Perm()==0700
}

func appendRecord(root,id string,r Record)bool {
    if !validID.MatchString(id)||!filepath.IsAbs(root){return false}
    base:=filepath.Join(root,"nodeaevor-console-archive")
    if !privateDir(base){return false}
    dir:=filepath.Join(base,id)
    if !privateDir(dir){return false}
    data,err:=json.Marshal(r)
    if err!=nil||len(data)>=maxSegment{return false}
    data=append(data,'\n')
    current:=filepath.Join(dir,"current.jsonl")
    previous:=filepath.Join(dir,"previous.jsonl")
    for _,p:=range []string{current,previous}{
        info,e:=os.Lstat(p)
        if e==nil&&(!info.Mode().IsRegular()||info.Mode().Perm()!=0600||info.Size()>maxSegment){return false}
        if e!=nil&&!os.IsNotExist(e){return false}
    }
    if info,e:=os.Stat(current);e==nil&&info.Size()+int64(len(data))>maxSegment {
        if os.Rename(current,previous)!=nil{return false}
    }
    f,err:=os.OpenFile(current,os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600)
    if err!=nil{return false}
    n,err:=f.Write(data)
    closeErr:=f.Close()
    return err==nil&&closeErr==nil&&n==len(data)
}

package stage06restart

import (
    "encoding/json"
    "io"
    "os"
    "path/filepath"
    "regexp"
    "sync"
    "time"
)

// A daemon-private admission journal. A reservation is persisted before a power
// action is attempted. No fallback to a volatile budget on a storage failure.
var durableMu sync.Mutex
var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func ReserveDurable(root, id string, now time.Time, max int, window, cooldown time.Duration) bool {
    if max==0 { return true }
    if max<1 || max>10 || window<time.Minute || window>24*time.Hour || cooldown<0 || cooldown>window || now.IsZero() || now.UnixNano()<=0 || !filepath.IsAbs(root) || !uuidPattern.MatchString(id) { return false }
    durableMu.Lock()
    defer durableMu.Unlock()
    dir:=filepath.Join(root,"nodeaevor-restart-budget")
    if err:=os.Mkdir(dir,0700); err!=nil && !os.IsExist(err) { return false }
    info,err:=os.Lstat(dir)
    if err!=nil || !info.IsDir() || info.Mode().Perm()!=0700 { return false }
    path:=filepath.Join(dir,id+".json")
    var history []int64
    info,err=os.Lstat(path)
    if err==nil {
        if !info.Mode().IsRegular() || info.Mode().Perm()!=0600 || info.Size()>4096 { return false }
        f,e:=os.Open(path)
        if e!=nil { return false }
        dec:=json.NewDecoder(io.LimitReader(f,4097))
        e=dec.Decode(&history)
        var extra any
        tail:=dec.Decode(&extra)
        f.Close()
        if e!=nil || tail!=io.EOF || history==nil || len(history)>10 { return false }
    } else if !os.IsNotExist(err) { return false }
    n:=now.UnixNano()
    active:=0
    for i,t:=range history {
        if t<=0 || t>n || (i>0 && t<history[i-1]) { return false }
        if n-t<int64(window) { active++ }
    }
    if len(history)>0 && n-history[len(history)-1]<int64(cooldown) { return false }
    if active>=max { return false }
    history=append(history,n)
    // Keep the last 10 reservations regardless of the previous configured window.
    if len(history)>10 { history=history[len(history)-10:] }
    tmp,err:=os.CreateTemp(dir,".reservation-")
    if err!=nil { return false }
    defer os.Remove(tmp.Name())
    defer tmp.Close()
    if err=json.NewEncoder(tmp).Encode(history);err!=nil { return false }
    if err=tmp.Sync();err!=nil { return false }
    if err=tmp.Close();err!=nil { return false }
    if err=os.Rename(tmp.Name(),path);err!=nil { return false }
    d,err:=os.Open(dir)
    if err!=nil { return false }
    defer d.Close()
    return d.Sync()==nil
}

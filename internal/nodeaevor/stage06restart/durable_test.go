package stage06restart

import ("os";"path/filepath";"testing";"time")

func TestDurableBudget(t *testing.T) {
    root:=t.TempDir()
    id:="12345678-1234-1234-1234-123456789abc"
    now:=time.Unix(1800000000,0)
    admit:=func(at time.Time)bool{return ReserveDurable(root,id,at,2,10*time.Minute,time.Minute)}
    if !admit(now)||admit(now.Add(30*time.Second))||!admit(now.Add(time.Minute))||admit(now.Add(2*time.Minute)){t.Fatal("cooldown or budget admission failed")}
    if admit(now.Add(-time.Hour)){t.Fatal("accepted clock regression")}
    if !admit(now.Add(11*time.Minute)){t.Fatal("expired budget did not clear")}
    // Bad data and a non-private directory must fail closed.
    if err:=os.WriteFile(filepath.Join(root,"nodeaevor-restart-budget",id+".json"),[]byte("corrupt"),0600);err!=nil{t.Fatal(err)}
    if admit(now.Add(time.Hour)){t.Fatal("accepted corrupted receipt")}
    if ReserveDurable(root,"../bad",now,1,time.Minute,0){t.Fatal("accepted traversal")}
}

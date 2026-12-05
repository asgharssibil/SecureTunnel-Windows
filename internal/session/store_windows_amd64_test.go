//go:build windows && amd64
package session
import("context";"net/netip";"os";"path/filepath";"bytes";"testing";"securetunnel/windows/internal/control";"securetunnel/windows/internal/engine")
func TestDurableProvisionStore(t *testing.T){
 root:=t.TempDir()
 s,e:=OpenPlanStore(root);if e!=nil{t.Fatal(e)}
 f,e:=NewStoreFactory(Binaries{},t.TempDir(),s,func(Plan)engine.Probe{return func(context.Context,uint64)error{return nil}},nil,func(uint64){})
 if e!=nil{t.Fatal(e)}
 if _,e=f.Lookup(id);e==nil{t.Fatal("unprovisioned ID accepted")}
 provision:=Provision(func(context.Context,string,string)(netip.Addr,netip.Addr,error){
  return netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),nil
 },s.Store)
 p:=control.ProvisionRequest{Version:1,ProfileID:id,Protocol:"trojan",Original:"trojan://synthetic-secret@example.test:443"}
 ctx:=context.Background()
 if e=provision(ctx,p);e!=nil{t.Fatal(e)}
 if e=provision(ctx,p);e!=nil{t.Fatal("identical retry",e)}
 if q,e:=f.Lookup(id);e!=nil||q.Engine!="sing-box"{t.Fatal("dynamic lookup failed",e)}
 q,e:=s.LookupPlan(id);if e!=nil{t.Fatal(e)}
 p.Original="trojan://changed-secret@example.test:443"
 if e=provision(ctx,p);e==nil{t.Fatal("immutable ID overwritten")}
 reopened,e:=OpenPlanStore(root);if e!=nil{t.Fatal(e)}
 if again,e:=reopened.LookupPlan(id);e!=nil||again!=q{t.Fatal("durable record mismatch",e)}
 path:=filepath.Join(root,id+".dpapi")
 b,e:=os.ReadFile(path);if e!=nil||bytes.Contains(b,[]byte("synthetic-secret")){t.Fatal("unencrypted record",e)}
 b[len(b)/2]^=1
 if e=os.WriteFile(path,b,0600);e!=nil{t.Fatal(e)}
 if _,e=OpenPlanStore(root);e==nil{t.Fatal("tampered record accepted")}
}

//go:build windows && amd64

package session
import("context";"net/netip";"os";"path/filepath";"testing";"securetunnel/windows/internal/control";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/lifecycle";"securetunnel/windows/internal/staging")
func TestProtectedSplitProvision(t *testing.T){
 base:=t.TempDir()
 policyRoot,recordRoot:=filepath.Join(base,"policy"),filepath.Join(base,"records")
 for _,root:=range []string{policyRoot,recordRoot}{lease,e:=staging.CreateProtectedRoot(root);if e!=nil{t.Fatal(e)};lease.Close()}
 paths:=[]string{`C:\Apps\browser.exe`}
 policy:=SplitPolicy{ProfileID:id,Mode:engine.SplitBypassSelected,Paths:paths}
 if e:=CreateProtectedSplitPolicy(policyRoot,policy);e!=nil{t.Fatal(e)}
 if e:=CreateProtectedSplitPolicy(policyRoot,policy);e==nil{t.Fatal("policy overwritten")}
 loaded,e:=LoadProtectedSplitPolicy(policyRoot);if e!=nil||loaded.ProfileID!=id||loaded.Mode!=policy.Mode{t.Fatal("policy load",e)}
 s,e:=OpenProtectedPlanStore(recordRoot);if e!=nil{t.Fatal(e)}
 defer s.Close()
 boot,e:=NewEndpointBootstrap(netip.MustParseAddr("192.0.2.53"),nil);if e!=nil{t.Fatal(e)}
 provision,e:=ProvisionWithSplitPolicy(boot,s.Store,loaded);if e!=nil{t.Fatal(e)}
 loaded.Paths[0]="invalid" // the running handler owns an immutable snapshot
 ctx:=context.Background()
 p:=control.ProvisionRequest{Version:1,ProfileID:id,Protocol:"trojan",Original:"trojan://synthetic@192.0.2.10:443?sni=example.test"}
 if e=provision(ctx,p);e!=nil{t.Fatal(e)}
 if e=provision(ctx,p);e!=nil{t.Fatal("idempotent retry",e)}
 got,e:=s.LookupPlan(id);if e!=nil||got.SplitMode()!=policy.Mode{t.Fatal("split plan missing",e)}
 s.Close()
 reopened,e:=OpenProtectedPlanStore(recordRoot);if e!=nil{t.Fatal(e)}
 defer reopened.Close()
 restored,e:=reopened.LookupPlan(id);if e!=nil||restored!=got{t.Fatal("restart lost split policy",e)}
 f,e:=NewStoreFactory(Binaries{},t.TempDir(),reopened,func(Plan)engine.Probe{return func(context.Context,uint64)error{return nil}},nil,func(uint64){})
 if e!=nil{t.Fatal(e)}
 candidate,e:=f.New(got.Target());if e!=nil{t.Fatal(e)}
 v,ok:=candidate.(lifecycle.ModeRestrictedEngine);if !ok||!v.AllowsKillMode(lifecycle.Off)||v.AllowsKillMode(lifecycle.Smart)||v.AllowsKillMode(lifecycle.Strict){t.Fatal("mode restrictions lost")}
 p.ProfileID="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 if e=Provision(boot,reopened.Store)(ctx,p);e!=nil{t.Fatal("legacy plan",e)}
 legacy,e:=reopened.LookupPlan(p.ProfileID);if e!=nil||legacy.SplitMode()!=engine.SplitDisabled{t.Fatal("unexpected legacy split")}
 path:=filepath.Join(policyRoot,"split-policy.dpapi")
 data,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)};data[len(data)/2]^=1
 if e=os.WriteFile(path,data,0600);e!=nil{t.Fatal(e)}
 if _,e=LoadProtectedSplitPolicy(policyRoot);e==nil{t.Fatal("tampered split policy accepted")}
}

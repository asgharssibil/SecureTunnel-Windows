//go:build windows && amd64

package session
import(
 "context"
 "encoding/json"
 "fmt"
 "net/netip"
 "os"
 "path/filepath"
 "testing"
 "time"
 winio "github.com/tailscale/go-winio"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/staging"
 "securetunnel/windows/internal/subscription"
 "securetunnel/windows/internal/vault"
)
func TestProtectedProvisionPipeline(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 // The caller reads its own user-scope vault. The privileged endpoint
 // receives only the explicit candidate, never the caller's filesystem path.
 v,e:=vault.New(t.TempDir());if e!=nil{t.Fatal(e)}
 raw:="trojan://synthetic-secret@example.test:443"
 candidates,e:=subscription.Parse(raw);if e!=nil{t.Fatal(e)}
 n,e:=v.Import(ctx,candidates);if e!=nil||n!=1{t.Fatal("import",e)}
 items,e:=v.List(ctx);if e!=nil||len(items)!=1{t.Fatal("list",e)}
 id:=items[0].ID
 proto,original,e:=v.Selected(ctx,id);if e!=nil||original!=raw{t.Fatal("selected candidate",e)}
 root:=filepath.Join(t.TempDir(),"protected")
 lease,e:=staging.CreateProtectedRoot(root);if e!=nil{t.Fatal(e)}
 lease.Close()
 store,e:=OpenProtectedPlanStore(root);if e!=nil{t.Fatal(e)}
 defer store.Close()
 f,e:=NewStoreFactory(Binaries{},t.TempDir(),store,func(Plan)engine.Probe{return func(context.Context,uint64)error{return nil}},nil,func(uint64){})
 if e!=nil{t.Fatal(e)}
 if _,e=f.Lookup(id);e==nil{t.Fatal("unknown profile accepted")}
 bootstrap:=func(_ context.Context,protocol,source string)(netip.Addr,netip.Addr,error){
  if protocol!="trojan"||source!=raw{return netip.Addr{},netip.Addr{},fmt.Errorf("unexpected fixture")}
  return netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),nil
 }
 user,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 name:=fmt.Sprintf("\\\\.\\pipe\\SecureTunnel.ProtectedProvision.Test.%d.%d",os.Getpid(),time.Now().UnixNano())
 listener,e:=control.Listen(name,user.User.Sid.String());if e!=nil{t.Fatal(e)}
 run,stop:=context.WithCancel(ctx);done:=make(chan error,1)
 go func(){done<-control.ServeProvision(run,listener,user.User.Sid.String(),Provision(bootstrap,store.Store))}()
 defer func(){stop();select{case e:=<-done:if e!=nil{t.Error("provision host shutdown",e)};case <-time.After(12*time.Second):t.Error("provision host shutdown timeout")}}()
 request:=control.ProvisionRequest{Version:control.Version,ProfileID:id,Protocol:proto,Original:original}
 send:=func(anonymous bool)control.Response{
  t.Helper()
  level:=winio.PipeImpLevelIdentification;if anonymous{level=winio.PipeImpLevelAnonymous}
  c,e:=winio.DialPipeAccessImpLevel(ctx,name,windows.GENERIC_READ|windows.GENERIC_WRITE,level);if e!=nil{t.Fatal(e)}
  defer c.Close();_=c.SetDeadline(time.Now().Add(5*time.Second))
  if e=control.WriteProvision(c,request);e!=nil{t.Fatal(e)}
  var reply control.Response;if e=json.NewDecoder(c).Decode(&reply);e!=nil{t.Fatal(e)};return reply
 }
 if reply:=send(true);reply.ErrorCode!="ACCESS_DENIED"{t.Fatal("anonymous accepted",reply)}
 if _,e=f.Lookup(id);e==nil{t.Fatal("unauthorized record published")}
 if reply:=send(false);reply.ErrorCode!=""||reply.CanConnect{t.Fatal("provision result",reply)}
 if reply:=send(false);reply.ErrorCode!=""{t.Fatal("idempotent retry failed",reply)}
 target,e:=f.Lookup(id);if e!=nil||target.Engine!="sing-box"{t.Fatal("factory lookup failed",e)}
 p,e:=f.Plan(target);if e!=nil||p.Endpoint().String()!="192.0.2.10:443"{t.Fatal("plan mismatch",e)}
 reopened,e:=OpenProtectedPlanStore(root);if e!=nil{t.Fatal(e)}
 defer reopened.Close()
 again,e:=reopened.LookupPlan(id);if e!=nil||again!=p{t.Fatal("restart plan mismatch",e)}
 t.Log("User DPAPI vault -> authenticated provisioning IPC -> protected machine DPAPI store -> dynamic engine lookup verified; no external connection")
}

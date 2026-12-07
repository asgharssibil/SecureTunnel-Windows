//go:build windows && amd64

package session
import(
 "context"
 "errors"
 "path/filepath"
 "net/netip"
 "strings"
 "sync/atomic"
 "time"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
 "securetunnel/windows/internal/staging"
)

// Runtime owns the protected store, pinned staging/binary directories and
// actual engine manager. The caller must supply an independently qualified
// guard, trusted installer manifest and approved health endpoint. This
// constructor does not assert global protection or enable production SCM.
type Runtime struct{
 Manager *lifecycle.Manager
 Factory *Factory
 Store *PlanStore
 leases []*staging.ProtectedRoot
}
type RuntimeConfig struct{
 Binaries Binaries
 PlanRoot,SessionRoot string
 Health network.HTTPSProbe
 Mode lifecycle.KillMode
 Timeout time.Duration
}
func separate(a,b string)bool{
 a,b=strings.ToLower(a),strings.ToLower(b)
 return a!=b&&!strings.HasPrefix(a,b+string(filepath.Separator))&&!strings.HasPrefix(b,a+string(filepath.Separator))
}
func NewProtectedRuntime(ctx context.Context,c RuntimeConfig,g lifecycle.Guard)(*Runtime,error){
 bad:=errors.New("protected session runtime unavailable")
 if ctx.Err()!=nil||g==nil||c.Timeout<time.Second||c.Timeout>time.Minute||!separate(c.PlanRoot,c.SessionRoot){return nil,bad}
 route,e:=NewTunnelRouteProbe([]netip.Addr{c.Health.Server.Addr()});if e!=nil{return nil,bad}
 data,e:=NewTunnelDataProbe(c.Health,func(p Plan)(netip.Addr,error){return p.TunnelSource(c.Health.Server.Addr().Is4())});if e!=nil{return nil,bad}
 out:=&Runtime{}
 ok:=false;defer func(){if !ok{out.closeLeases()}}()
 seen:=[]string{c.PlanRoot,c.SessionRoot}
 out.Store,e=OpenProtectedPlanStore(c.PlanRoot);if e!=nil{return nil,bad}
 lease,e:=staging.OpenProtectedRoot(c.SessionRoot);if e!=nil{return nil,bad};out.leases=append(out.leases,lease)
 bins:=c.Binaries
 checked:=map[string]bool{}
 for _,v:=range [][2]string{{bins.AWGHost,bins.AWGHostSHA},{bins.AWGDLL,bins.AWGDLLSHA},{bins.WireGuard,bins.WireGuardSHA},{bins.SingBox,bins.SingBoxSHA}}{
  dir:=filepath.Dir(v[0]);key:=strings.ToLower(dir)
  if !checked[key]{
   for _,prior:=range seen{if !separate(prior,dir){return nil,bad}}
   b,e:=staging.OpenProtectedRoot(dir);if e!=nil{return nil,bad};out.leases=append(out.leases,b);seen=append(seen,dir);checked[key]=true
  }
  if e=engine.VerifyBinary(v[0],v[1]);e!=nil{return nil,bad}
 }
 // No process may start until the manager is fully constructed. Avoid
 // callback publication races using an atomic pointer.
 var manager atomic.Pointer[lifecycle.Manager]
 out.Factory,e=NewStoreFactory(bins,c.SessionRoot,out.Store,route,data,func(gen uint64){if m:=manager.Load();m!=nil{go m.ReportFailure(gen)}})
 if e!=nil{return nil,bad}
 out.Manager,e=lifecycle.NewDataVerifiedManager(ctx,g,out.Factory,c.Timeout,c.Mode)
 if e!=nil{return nil,bad}
 manager.Store(out.Manager);ok=true;return out,nil
}
func(r *Runtime)closeLeases(){
 if r.Store!=nil{r.Store.Close()}
 for i:=len(r.leases)-1;i>=0;i--{r.leases[i].Close()}
 r.leases=nil
}
// Close must follow listener shutdown; retain leases on unconfirmed engine
// cleanup so a running worker cannot lose its protected directory.
func(r *Runtime)Close()error{
 if r.Manager!=nil{if e:=r.Manager.Shutdown();e!=nil{return e}}
 r.closeLeases();return nil
}

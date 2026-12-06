//go:build windows && amd64

package session
import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "sync"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/staging"
)

// Paths and hashes are installer-provisioned, never profile fields.
// Caller must establish immutable trusted directory ancestry and verify
// publisher signatures. Hashes alone cannot authenticate a publisher.
type Binaries struct{
 AWGHost,AWGHostSHA,AWGDLL,AWGDLLSHA string
 WireGuard,WireGuardSHA string
 SingBox,SingBoxSHA string
}
type ProbeFor func(Plan)engine.Probe
type Factory struct{
 bins Binaries
 root string
 plans map[string]Plan
 store *PlanStore
 probe ProbeFor
 dataProbe ProbeFor
 failure engine.Failure
}
// NewFactory snapshots a trusted registry. Replacing the registry requires
// a separately synchronized service operation. No network activity occurs.
func NewFactory(b Binaries,root string,plans []Plan,probe ProbeFor,fail engine.Failure)(*Factory,error){
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root||len(plans)==0||len(plans)>1500||probe==nil||fail==nil{return nil,errors.New("invalid session factory")}
 f:=&Factory{bins:b,root:root,plans:map[string]Plan{},probe:probe,failure:fail}
 for _,p:=range plans{
  if !validID(p.target.ID)||p.config==""||!p.endpoint.IsValid(){return nil,errors.New("invalid trusted plan")}
  if _,ok:=f.plans[p.target.ID];ok{return nil,errors.New("duplicate trusted plan")}
  f.plans[p.target.ID]=p
 }
 return f,nil
}
// NewDataVerifiedFactory supplies a distinct authenticated transfer probe.
// The initial probe still checks local route readiness while the guard holds.
func NewDataVerifiedFactory(b Binaries,root string,plans []Plan,route,data ProbeFor,fail engine.Failure)(*Factory,error){
 if data==nil{return nil,errors.New("missing data path probe")}
 f,e:=NewFactory(b,root,plans,route,fail);if e!=nil{return nil,e};f.dataProbe=data;return f,nil
}
// NewStoreFactory connects newly provisioned immutable profiles to the
// engine manager without restarting the service. Store and session roots
// must be distinct, protected installer-owned directories.
func NewStoreFactory(b Binaries,root string,store *PlanStore,route,data ProbeFor,fail engine.Failure)(*Factory,error){
 if store==nil||!filepath.IsAbs(root)||filepath.Clean(root)!=root||root==store.root||route==nil||fail==nil{return nil,errors.New("invalid store factory")}
 return &Factory{bins:b,root:root,store:store,probe:route,dataProbe:data,failure:fail},nil
}
func(f *Factory)lookupPlan(id string)(Plan,error){
 if f.store!=nil{return f.store.LookupPlan(id)}
 p,ok:=f.plans[id];if !ok{return Plan{},errors.New("profile unavailable")};return p,nil
}
func(f *Factory)Lookup(id string)(lifecycle.Profile,error){
 p,e:=f.lookupPlan(id);if e!=nil{return lifecycle.Profile{},e};return p.target,nil
}
func(f *Factory)Plan(p lifecycle.Profile)(Plan,error){
 v,e:=f.lookupPlan(p.ID);if e!=nil||v.target!=p{return Plan{},errors.New("profile unavailable")};return v,nil
}
func(f *Factory)Validate(ctx context.Context,p lifecycle.Profile)error{
 if e:=ctx.Err();e!=nil{return e}
 v,e:=f.Plan(p);if e!=nil{return e}
 b:=f.bins
 switch v.target.Engine{
 case "AmneziaWG":
  if e=engine.VerifyBinary(b.AWGHost,b.AWGHostSHA);e!=nil{return e};return engine.VerifyBinary(b.AWGDLL,b.AWGDLLSHA)
 case "WireGuard":return engine.VerifyBinary(b.WireGuard,b.WireGuardSHA)
 case "sing-box":return engine.VerifyBinary(b.SingBox,b.SingBoxSHA)
 }
 return errors.New("unknown engine")
}
func(f *Factory)New(p lifecycle.Profile)(lifecycle.Engine,error){
 v,e:=f.Plan(p);if e!=nil{return nil,e}
 probe:=f.probe(v);if probe==nil{return nil,errors.New("missing data path verifier")}
 // New is called before Hold. Do not start a child, create a service, or
 // write a config until Start executes under the manager's guard.
 base:=&prepared{plan:v,root:f.root,bins:f.bins,probe:probe,fail:f.failure}
 if f.dataProbe!=nil{
  data:=f.dataProbe(v);if data==nil{return nil,errors.New("missing data path verifier")}
  return &dataVerified{prepared:base,data:data},nil
 }
 return base,nil
}
type prepared struct{
 mu sync.Mutex
 plan Plan
 root string
 bins Binaries
 probe engine.Probe
 fail engine.Failure
 active lifecycle.Engine
 generation uint64
 dir,file string
}
func(p *prepared)AllowsKillMode(mode lifecycle.KillMode)bool{
 return p.plan.SplitMode()==engine.SplitDisabled||mode==lifecycle.Off
}
var _ lifecycle.ModeRestrictedEngine=(*prepared)(nil)
func(p *prepared)Start(ctx context.Context,target lifecycle.Profile,g uint64)error{
 p.mu.Lock();defer p.mu.Unlock()
 if p.active!=nil||p.dir!=""||target!=p.plan.target||g==0{return errors.New("invalid prepared session")}
 if e:=ctx.Err();e!=nil{return e}
 b:=p.bins
 var e error
 switch target.Engine{
 case "sing-box":
  v,err:=engine.NewSingBox(b.SingBox,b.SingBoxSHA,p.plan.config,p.probe,p.fail);if err!=nil{return err};p.active=v
 case "WireGuard","AmneziaWG":
  // A separate directory prevents old staged config collisions while the
  // reserved SCM service names are serialized by lifecycle.Manager.
  p.dir,e=os.MkdirTemp(p.root,"session-");if e!=nil{return errors.New("session staging directory unavailable")}
  name:="SecureTunnelAWG.dpapi";if target.Engine=="WireGuard"{name="SecureTunnelWG.conf.dpapi"}
  p.file=filepath.Join(p.dir,name)
  if e=staging.Create(p.file,[]byte(p.plan.config));e!=nil{return e}
  var v *engine.WireGuard
  if target.Engine=="WireGuard"{v,e=engine.NewWireGuard(b.WireGuard,b.WireGuardSHA,p.file,p.probe,p.fail)}else{v,e=engine.NewAmneziaWG(b.AWGHost,b.AWGHostSHA,b.AWGDLL,b.AWGDLLSHA,p.file,p.probe,p.fail)}
  if e!=nil{return e};p.active=v
 default:return errors.New("unknown engine")
 }
 if e!=nil{return e}
 if e=p.active.Start(ctx,target,g);e!=nil{return e};p.generation=g;return nil
}
func(p *prepared)Verify(ctx context.Context)error{
 p.mu.Lock();defer p.mu.Unlock()
 if p.active==nil{return errors.New("engine unavailable")}
 return p.active.Verify(ctx)
}
func(p *prepared)Stop(ctx context.Context)error{
 p.mu.Lock();defer p.mu.Unlock()
 if p.active!=nil{
  if e:=p.active.Stop(ctx);e!=nil{return e}
  p.active=nil
 }
 // No recursive deletion, and do not remove a staged file while the SCM
 // worker might still be reading it. Retain the directory on cleanup error.
 if p.file!=""{if e:=os.Remove(p.file);e!=nil&&!os.IsNotExist(e){return errors.New("staged profile cleanup failed")};p.file=""}
 if p.dir!=""{if e:=os.Remove(p.dir);e!=nil&&!os.IsNotExist(e){return errors.New("session directory cleanup failed")};p.dir=""}
 return nil
}
var _ lifecycle.Factory=(*Factory)(nil)
var _ lifecycle.Engine=(*prepared)(nil)

// This optional interface is implemented only for the factory constructed
// with a genuine second-phase verifier. No fallback to a route-only probe.
type dataVerified struct{*prepared;data engine.Probe}
func(p *dataVerified)VerifyDataPath(ctx context.Context)error{
 p.mu.Lock();defer p.mu.Unlock()
 if p.active==nil||p.generation==0{return errors.New("engine unavailable")}
 return p.data(ctx,p.generation)
}
var _ lifecycle.DataPathVerifier=(*dataVerified)(nil)

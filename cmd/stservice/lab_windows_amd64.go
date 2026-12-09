//go:build windows && amd64

package main

import(
 "context"
 "errors"
 "net"
 "net/netip"
 "os"
 "path/filepath"
 "sync/atomic"
 "time"
 "golang.org/x/sys/windows/svc"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/engine"
 "strings"
 "securetunnel/windows/internal/guard"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/staging"
)

// Explicit isolated lab only. No global firewall rules, no public probe
// default, no DNS bootstrap while a session is active. CanConnect remains
// false in IPC because system-wide protection is not qualified.
func(s service)executeLab(requests <-chan svc.ChangeRequest,status chan<- svc.Status)(bool,uint32){
 status<-svc.Status{State:svc.StartPending,WaitHint:30000}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 c,configLease,e:=loadLabConfig(s.labRoot);if e!=nil{return true,20};defer configLease.Close()
 journalLease,e:=staging.OpenProtectedRoot(c.JournalRoot);if e!=nil{return true,21};defer journalLease.Close()
 dllLease,e:=staging.OpenProtectedRoot(filepath.Dir(c.WFPDLL));if e!=nil{return true,21};defer dllLease.Close()
 scope,e:=os.Executable();if e!=nil{return true,21}
 scopeLease,e:=staging.OpenProtectedRoot(filepath.Dir(scope));if e!=nil{return true,21};defer scopeLease.Close()
 journal:=filepath.Join(journalLease.Path(),"wfp-policy-v2.dpapi")
 var keys guard.DualKeys
 if _,e=os.Lstat(journal);os.IsNotExist(e){keys,e=guard.CreateDualJournal(journal,scope)}else if e==nil{keys,e=guard.ReadDualJournal(journal,scope)}
 if e!=nil{return true,21}
 var factory atomic.Pointer[session.Factory]
 bad:=errors.New("lab interface unavailable")
 endpoint:=func(ctx context.Context,p lifecycle.Profile)(*guard.DualEndpoint,error){
  if ctx.Err()!=nil{return nil,ctx.Err()}
  f:=factory.Load();if f==nil{return nil,bad}
  plan,e:=f.Plan(p);if e!=nil{return nil,bad}
  index,e:=network.BestInterface(plan.Endpoint().Addr());if e!=nil{return nil,bad}
  n,e:=net.InterfaceByIndex(int(index));if e!=nil||n.Flags&net.FlagUp==0||n.Flags&net.FlagLoopback!=0{return nil,bad}
  switch n.Name{case "SecureTunnelAWG","SecureTunnelWG","SecureTunnelProxy":return nil,bad}
  identity,e:=guard.Interface(index);if e!=nil{return nil,bad}
  tcp,udp:=plan.Transport()
  var mask uint32
  if tcp{mask|=guard.TransportTCP};if udp{mask|=guard.TransportUDP}
  if mask==0{return nil,bad}
  return &guard.DualEndpoint{Address:plan.Endpoint(),Transports:mask,Physical:identity},nil
 }
 tunnel:=func(ctx context.Context,p lifecycle.Profile)(guard.Identity,error){
  if ctx.Err()!=nil{return guard.Identity{},ctx.Err()}
  name:=""
  switch p.Engine{case "AmneziaWG":name="SecureTunnelAWG";case "WireGuard":name="SecureTunnelWG";case "sing-box":name="SecureTunnelProxy";default:return guard.Identity{},bad}
  n,e:=net.InterfaceByName(name);if e!=nil||n.Flags&net.FlagUp==0{return guard.Identity{},bad}
  return guard.Interface(uint32(n.Index))
 }
 g,e:=guard.NewDualScoped(c.WFPDLL,c.WFPSHA256,scope,keys,endpoint,tunnel);if e!=nil{return true,21}
 // On restart establish a scoped block-only hold before accepting commands.
 // This does not claim orphan native engines have been retired.
 if e=g.Hold(ctx,lifecycle.Profile{});e!=nil{return true,21}
 runtime,e:=session.NewProtectedRuntime(ctx,session.RuntimeConfig{
  Binaries:c.Binaries,PlanRoot:c.PlanRoot,SessionRoot:c.SessionRoot,
  Health:network.HTTPSProbe{Server:c.HealthServer,ServerName:c.HealthName},
  Mode:c.killMode(),Timeout:15*time.Second,
 },g);if e!=nil{return true,22}
 // The strict scoped hold is established before recovery. Never adopt a
 // pre-crash native service as connected. Refuse ambiguous ownership.
 recoverCtx,endRecovery:=context.WithTimeout(ctx,25*time.Second)
 e=session.RecoverNativeSessions(recoverCtx,c.SessionRoot,c.Binaries);endRecovery()
 if e!=nil{_ = runtime.Close();return true,28}
 factory.Store(runtime.Factory)
 // Off is explicit and releases only this scoped hold after verified
 // recovery. Never leave a hidden persistent rule in a disconnected Off
 // session. Split routing in this mode is laboratory-only.
 if c.killMode()!=lifecycle.Strict{if e=g.Release(ctx);e!=nil{_ = runtime.Close();return true,28}}
 // Numeric endpoints require no DNS. An explicitly configured DoT
 // resolver is allowed only when the lifecycle manager is idle and owns
 // the same guard for the entire lookup. No OS resolver fallback.
 boot,e:=session.NewEndpointBootstrap(c.TunnelDNS,nil);if e!=nil{_ = runtime.Close();return true,23}
 if c.ResolverServer.IsValid(){
  guarded,e:=session.NewScopedDNSBootstrap(c.TunnelDNS,g,network.TLSResolver{Server:c.ResolverServer,ServerName:c.ResolverName,Source:c.ResolverSource})
  if e!=nil{_ = runtime.Close();return true,23}
  numeric:=boot
  boot=func(ctx context.Context,protocol,raw string)(ip,dns netip.Addr,err error){
   spec,e:=session.CandidateEndpoint(protocol,raw);if e!=nil{return ip,dns,e}
   if _,e=netip.ParseAddr(spec.Host);e==nil{return numeric(ctx,protocol,raw)}
   e=runtime.Manager.WithIdleBootstrap(ctx,func(c context.Context)error{
    ip,dns,err=guarded(c,protocol,raw);return err
   })
   if e!=nil{return netip.Addr{},netip.Addr{},e}
   return ip,dns,nil
  }
 }
 provisionHandler:=session.Provision(boot,runtime.Store.Store)
 var allowedSplit *session.SplitPolicy
 if c.SplitRoot!=""{
  policy,e:=session.LoadProtectedSplitPolicy(c.SplitRoot)
  // IncludeSelected's broad lexical complement cannot safely establish
  // executable identity (short names, hardlinks, renamed binaries).
  if e!=nil||policy.Mode!=engine.SplitBypassSelected{_ = runtime.Close();return true,29}
  for _,p:=range policy.Paths{
   if strings.EqualFold(p,scope){_ = runtime.Close();return true,29}
   canonical,e:=filepath.EvalSymlinks(p)
   if e!=nil||!strings.EqualFold(canonical,p){_ = runtime.Close();return true,29}
   info,e:=os.Stat(p);if e!=nil||!info.Mode().IsRegular(){_ = runtime.Close();return true,29}
  }
  provisionHandler,e=session.ProvisionWithSplitPolicy(boot,runtime.Store.Store,policy);if e!=nil{_ = runtime.Close();return true,29}
  allowedSplit=&policy
 }
 // A previously accepted immutable profile can switch while connected
 // without reopening bootstrap DNS or replacing its stored endpoint.
 provisionHandler=session.ProvisionRegistered(runtime.Store.LookupPlan,provisionHandler,allowedSplit,c.TunnelDNS)
 l,e:=control.Listen(control.PipeName,s.userSID);if e!=nil{_ = runtime.Close();return true,24}
 defer l.Close()
 provision,e:=control.Listen(control.ProvisionPipeName,s.userSID);if e!=nil{_ = runtime.Close();return true,24}
 defer provision.Close()
 lookup:=func(id string)(lifecycle.Profile,error){
  p,e:=runtime.Store.LookupPlan(id);if e!=nil{return lifecycle.Profile{},e}
  if !p.MatchesLabSplit(allowedSplit){return lifecycle.Profile{},errors.New("lab split policy unavailable")}
  return p.Target(),nil
 }
 count:=2
 done:=make(chan error,2)
 go func(){done<-control.RunIsolatedLabHost(ctx,l,s.userSID,runtime.Manager,lookup,2*time.Second,2*time.Minute)}()
 go func(){done<-control.ServeProvision(ctx,provision,s.userSID,provisionHandler)}()
 running:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
 status<-running
 finish:=func(code uint32)(bool,uint32){
  cancel()
  deadline:=time.NewTimer(130*time.Second);defer deadline.Stop()
  tick:=time.NewTicker(5*time.Second);defer tick.Stop()
  checkpoint:=uint32(1)
  pending:=func(){status<-svc.Status{State:svc.StopPending,WaitHint:15000,CheckPoint:checkpoint};checkpoint++}
  pending()
  for count>0{select{
   case err:=<-done:count--;if err!=nil&&code==0{code=25}
   case <-tick.C:pending()
   case <-deadline.C:return true,26
  }}
  // The host has already retired the backend; Close also verifies shutdown
  // and releases the root leases. Strict retains its journaled scoped hold.
  if e:=runtime.Close();e!=nil{return true,27}
  return code!=0,code
 }
 for{select{
 case <-done:count--;return finish(25)
 case r,ok:=<-requests:
  if !ok{return finish(0)}
  switch r.Cmd{case svc.Interrogate:status<-running;case svc.Stop,svc.Shutdown:return finish(0)}
 }}
}

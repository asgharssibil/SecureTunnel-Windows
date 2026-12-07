//go:build windows && amd64

package main

import(
 "context"
 "net/netip"
 "os"
 "path/filepath"
 "time"
 "golang.org/x/sys/windows/svc"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/guard"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
 svcapp "securetunnel/windows/internal/service"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/staging"
)
const name="SecureTunnelWindows"
type service struct{
 userSID string
 root string
 splitRoot string
 dns netip.Addr
 journalRoot,dll,digest,serverName string
 resolver netip.AddrPort
 source netip.Addr
}
func(s service)Execute(_ []string,requests <-chan svc.ChangeRequest,status chan<- svc.Status)(bool,uint32){
 status<-svc.Status{State:svc.StartPending,WaitHint:5000}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 var provision control.ProvisionHandler
 if s.root!=""{
  // Provision-only development mode: explicitly installed by an admin.
  // No network access or OS DNS, no tunnel start, no WFP activation.
  store,e:=session.OpenProtectedPlanStore(s.root);if e!=nil{return true,4}
  defer store.Close()
  bootstrap,e:=session.NewEndpointBootstrap(s.dns,nil);if e!=nil{return true,4}
  if s.journalRoot!=""{
   // Explicit development opt-in, separate protected roots, dedicated
   // executable-scoped policy. Never authorize a user-provided resolver.
   if s.journalRoot==s.root{return true,6}
   lease,e:=staging.OpenProtectedRoot(s.journalRoot);if e!=nil{return true,6};defer lease.Close()
   dllLease,e:=staging.OpenProtectedRoot(filepath.Dir(s.dll));if e!=nil{return true,6};defer dllLease.Close()
   scope,e:=os.Executable();if e!=nil{return true,6}
   journal:=filepath.Join(lease.Path(),"wfp-policy-v2.dpapi")
   var keys guard.DualKeys
   if _,e=os.Lstat(journal);os.IsNotExist(e){keys,e=guard.CreateDualJournal(journal,scope)}else if e==nil{keys,e=guard.ReadDualJournal(journal,scope)}
   if e!=nil{return true,6}
   g,e:=guard.NewDualScoped(s.dll,s.digest,scope,keys,func(context.Context,lifecycle.Profile)(*guard.DualEndpoint,error){return nil,nil},func(context.Context,lifecycle.Profile)(guard.Identity,error){return guard.Identity{},nil});if e!=nil{return true,6}
   // Startup recovery and shutdown leave the dedicated service scope
   // blocked; its persisted journal is needed for explicit removal.
   if e=g.Hold(ctx,lifecycle.Profile{});e!=nil{return true,6}
   bootstrap,e=session.NewScopedDNSBootstrap(s.dns,g,network.TLSResolver{Server:s.resolver,ServerName:s.serverName,Source:s.source});if e!=nil{return true,6}
  }
  provision=session.Provision(bootstrap,store.Store)
  if s.splitRoot!=""{
   if s.splitRoot==s.root{return true,7}
   policy,e:=session.LoadProtectedSplitPolicy(s.splitRoot);if e!=nil{return true,7}
   provision,e=session.ProvisionWithSplitPolicy(bootstrap,store.Store,policy);if e!=nil{return true,7}
  }
 }
 l,e:=control.Listen(control.PipeName,s.userSID);if e!=nil{return true,1}
 defer l.Close()
 count:=1
 done:=make(chan error,2)
 if provision!=nil{
  p,e:=control.Listen(control.ProvisionPipeName,s.userSID);if e!=nil{return true,5}
  defer p.Close()
  count++
  go func(){done<-control.ServeProvision(ctx,p,s.userSID,provision)}()
 }
 go func(){done<-control.ServeCommands(ctx,l,s.userSID,control.DevelopmentDispatch)}()
 running:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
 status<-running
 finish:=func(code uint32)(bool,uint32){
  status<-svc.Status{State:svc.StopPending,WaitHint:16000}
  cancel()
  deadline:=time.NewTimer(15*time.Second);defer deadline.Stop()
  for count>0{
   select{
   case e:=<-done:count--;if e!=nil&&code==0{code=2}
   case <-deadline.C:return true,3
   }
  }
  return code!=0,code
 }
 for{select{
 case <-done:
  count--
  // Unexpected termination of either listener interrupts the whole host.
  return finish(2)
 case r,ok:=<-requests:
  if !ok{return finish(0)}
  switch r.Cmd{
  case svc.Interrogate:status<-running
  case svc.Stop,svc.Shutdown:return finish(0)
  }
 }}
}
// production is the installed service mode. Every path and engine digest
// comes from an installer-written configuration file, never from argv of an
// unprivileged caller and never from IPC.
type production struct{ config string }
func (p production) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
 status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
 info, e := os.Stat(p.config)
 if e != nil || info.IsDir() || info.Size() <= 0 || info.Size() > 64*1024 {
  return true, 8
 }
 raw, e := os.ReadFile(p.config)
 if e != nil {
  return true, 8
 }
 cfg, e := svcapp.ParseConfig(raw)
 for i := range raw {
  raw[i] = 0
 }
 if e != nil {
  return true, 8
 }
 host, e := svcapp.New(cfg)
 if e != nil {
  return true, 9
 }
 defer host.Close()
 ctx, cancel := context.WithCancel(context.Background())
 defer cancel()
 done := make(chan error, 1)
 go func() { done <- host.Run(ctx) }()
 running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
 status <- running
 for {
  select {
  case e := <-done:
   // An unexpected transport failure stops the service with a distinct code.
   if e != nil {
    return true, 10
   }
   return false, 0
  case r, ok := <-requests:
   if !ok {
    cancel()
    return false, 0
   }
   switch r.Cmd {
   case svc.Interrogate:
    status <- running
   case svc.Stop, svc.Shutdown:
    status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
    cancel()
    select {
    case e := <-done:
     if e != nil {
      return true, 10
     }
     return false, 0
    case <-time.After(28 * time.Second):
     return true, 3
    }
   }
  }
 }
}
func main(){
 // Installed service mode: the configuration path is written by the installer
 // into a SYSTEM/Administrators protected directory.
 if len(os.Args) == 3 && os.Args[1] == "--serve" {
  if e := svc.Run(name, production{config: os.Args[2]}); e != nil {
   os.Exit(1)
  }
  return
 }
 // The root initializer is create-only and requires administrator access.
 // Never invoke it from the GUI or use paths received through IPC.
 if len(os.Args)==3&&os.Args[1]=="--init-provision-root"{
  root,e:=staging.CreateProtectedRoot(os.Args[2]);if e!=nil{os.Exit(2)}
  root.Close();return
 }
 // Admin-only development policy initializer. No change to active sessions.
 if len(os.Args)>=6&&os.Args[1]=="--init-split-policy"{
  if e:=session.CreateProtectedSplitPolicy(os.Args[2],session.SplitPolicy{ProfileID:os.Args[3],Mode:engine.SplitMode(os.Args[4]),Paths:os.Args[5:]});e!=nil{os.Exit(2)}
  return
 }
 if len(os.Args)!=2&&len(os.Args)!=5&&len(os.Args)!=7&&len(os.Args)!=12{os.Exit(2)}
 s:=service{userSID:os.Args[1]}
 if _,e:=control.Descriptor(s.userSID);e!=nil{os.Exit(2)}
 if len(os.Args)>=5{
  if os.Args[2]!="--provision-only"{os.Exit(2)}
  s.root=os.Args[3]
  var e error;s.dns,e=netip.ParseAddr(os.Args[4]);if e!=nil||s.root==""{os.Exit(2)}
 }
 if len(os.Args)==7{
  if os.Args[5]!="--split-policy"||os.Args[6]==""{os.Exit(2)}
  s.splitRoot=os.Args[6]
 }
 if len(os.Args)==12{
  if os.Args[5]!="--scoped-dot"||os.Args[6]==""{os.Exit(2)}
  s.journalRoot,s.dll,s.digest,s.serverName=os.Args[6],os.Args[7],os.Args[8],os.Args[10]
  var e error;s.resolver,e=netip.ParseAddrPort(os.Args[9]);if e!=nil{os.Exit(2)}
  s.source,e=netip.ParseAddr(os.Args[11]);if e!=nil{os.Exit(2)}
 }
 if e:=svc.Run(name,s);e!=nil{os.Exit(1)}
}

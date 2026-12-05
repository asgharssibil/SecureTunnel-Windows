//go:build windows && amd64

package main

import(
 "context"
 "net/netip"
 "os"
 "time"
 "golang.org/x/sys/windows/svc"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/staging"
)
const name="SecureTunnelWindows"
type service struct{
 userSID string
 root string
 dns netip.Addr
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
  provision=session.Provision(bootstrap,store.Store)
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
func main(){
 // The root initializer is create-only and requires administrator access.
 // Never invoke it from the GUI or use paths received through IPC.
 if len(os.Args)==3&&os.Args[1]=="--init-provision-root"{
  root,e:=staging.CreateProtectedRoot(os.Args[2]);if e!=nil{os.Exit(2)}
  root.Close();return
 }
 if len(os.Args)!=2&&len(os.Args)!=5{os.Exit(2)}
 s:=service{userSID:os.Args[1]}
 if _,e:=control.Descriptor(s.userSID);e!=nil{os.Exit(2)}
 if len(os.Args)==5{
  if os.Args[2]!="--provision-only"{os.Exit(2)}
  s.root=os.Args[3]
  var e error;s.dns,e=netip.ParseAddr(os.Args[4]);if e!=nil||s.root==""{os.Exit(2)}
 }
 if e:=svc.Run(name,s);e!=nil{os.Exit(1)}
}

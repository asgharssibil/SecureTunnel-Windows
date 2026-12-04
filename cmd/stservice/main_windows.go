//go:build windows

package main
import("context";"os";"time";"golang.org/x/sys/windows/svc";"securetunnel/windows/internal/control")
const name="SecureTunnelWindows"
type service struct{userSID string}
func(s service)Execute(_ []string,requests <-chan svc.ChangeRequest,status chan<- svc.Status)(bool,uint32){
 status<-svc.Status{State:svc.StartPending,WaitHint:5000}
 l,e:=control.Listen(control.PipeName,s.userSID);if e!=nil{return true,1}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 done:=make(chan error,1);go func(){done<-control.ServeCommands(ctx,l,s.userSID,control.DevelopmentDispatch)}()
 running:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
 status<-running
 for{select{
 case e:=<-done:if e!=nil{return true,2};return false,0
 case r,ok:=<-requests:
  if !ok{cancel();return false,0}
  switch r.Cmd{
  case svc.Interrogate:status<-running
  case svc.Stop,svc.Shutdown:
   status<-svc.Status{State:svc.StopPending,WaitHint:6000};cancel()
   select{case e:=<-done:if e!=nil{return true,2};return false,0;case <-time.After(5*time.Second):return true,3}
  }
 }}
}
func main(){
 // This dev host is not an installer; SCM must supply an installer-validated SID.
 if len(os.Args)!=2{os.Exit(2)}
 if _,e:=control.Descriptor(os.Args[1]);e!=nil{os.Exit(2)}
 if e:=svc.Run(name,service{os.Args[1]});e!=nil{os.Exit(1)}
}

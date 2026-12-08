//go:build windows

package control
import(
 "context"
 "errors"
 "net"
 "time"
)
// MonitoredBackend is the real lifecycle manager, or an explicitly injected
// test backend. Production must provision a qualified system-wide guard and
// trusted plan registry before using this host. It does not enable the
// currently status-only SCM entrypoint.
type MonitoredBackend interface{
 Backend
 Monitor(context.Context,time.Duration)error
}
// RunSessionHost owns the authenticated command transport, serialized
// dispatcher, health monitor and shutdown. A transport/monitor failure
// cancels both; cleanup retains protection. Never hide a failed cleanup.
func RunSessionHost(ctx context.Context,l net.Listener,sid string,b MonitoredBackend,lookup Lookup,interval,shutdown time.Duration)error{
 return runSessionHost(ctx,l,sid,b,lookup,interval,shutdown,false)
}
// The explicit lab SCM mode is the only service that advertises LabMode.
// CanConnect remains false; no production protection claim.
func RunIsolatedLabHost(ctx context.Context,l net.Listener,sid string,b MonitoredBackend,lookup Lookup,interval,shutdown time.Duration)error{
 return runSessionHost(ctx,l,sid,b,lookup,interval,shutdown,true)
}
func runSessionHost(ctx context.Context,l net.Listener,sid string,b MonitoredBackend,lookup Lookup,interval,shutdown time.Duration,lab bool)error{
 if l==nil{return errors.New("missing session listener")}
 defer l.Close()
 if b==nil||lookup==nil||interval<250*time.Millisecond||interval>time.Minute||shutdown<=0||shutdown>5*time.Minute{return errors.New("invalid session host")}
 d,e:=newDispatcher(b,lookup,lab);if e!=nil{return e}
 run,cancel:=context.WithCancel(ctx);defer cancel()
 pipeDone,monitorDone:=make(chan error,1),make(chan error,1)
 go func(){pipeDone<-ServeCommands(run,l,sid,d.Dispatch)}()
 go func(){monitorDone<-b.Monitor(run,interval)}()
 var pipeErr,monitorErr error
 pipeFinished,monitorFinished:=false,false
 select{
 case <-ctx.Done():
 case pipeErr=<-pipeDone:pipeFinished=true
 case monitorErr=<-monitorDone:monitorFinished=true
 }
 cancel()
 stop,done:=context.WithTimeout(context.Background(),shutdown);defer done()
 // Stop accepting commands even if the monitor is still completing a
 // cooperative bounded probe. Close serializes the backend shutdown.
 if e=d.Close(stop);e!=nil{return errors.New("session shutdown not confirmed")}
 if !pipeFinished{select{case pipeErr=<-pipeDone:case <-stop.Done():return errors.New("pipe shutdown timed out")}}
 if !monitorFinished{select{case monitorErr=<-monitorDone:case <-stop.Done():return errors.New("monitor shutdown timed out")}}
 if pipeErr!=nil||monitorErr!=nil||ctx.Err()==nil{return errors.New("session host interrupted")}
 return nil
}

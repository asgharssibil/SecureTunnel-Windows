//go:build windows

package engine

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "time"
 "sync"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/profile"
)
const wgServiceName="WireGuardTunnel$SecureTunnelWG"
// WireGuard uses the official WireGuard for Windows tunnel service, not AWG.
// The binary and staged configuration must be in installer/service-owned
// directories with verified ACLs and no reparse points. Do not expose their
// paths to IPC. A genuine WFP guard must hold before Start is called.
type WireGuard struct{
 binary,digest,configPath string
 serviceName,engineName string
 serviceArgs []string
 validate func()error
 probe Probe
 failure Failure
 mu sync.Mutex
 manager *mgr.Mgr
 service *mgr.Service
 done chan struct{}
 generation uint64
 stopping bool
}
func NewWireGuard(binary,digest,configPath string,probe Probe,failure Failure)(*WireGuard,error){
 if probe==nil||failure==nil||!filepath.IsAbs(configPath)||filepath.Clean(configPath)!=configPath||filepath.Base(configPath)!="SecureTunnelWG.conf"{return nil,errors.New("invalid WireGuard construction")}
 if e:=VerifyBinary(binary,digest);e!=nil{return nil,e}
 w:=&WireGuard{binary:binary,digest:digest,configPath:configPath,probe:probe,failure:failure,serviceName:wgServiceName,engineName:"WireGuard",serviceArgs:[]string{"/tunnelservice",configPath}}
 w.validate=w.checkConfig
 if e:=w.validate();e!=nil{return nil,e};return w,nil
}
func(w *WireGuard)checkConfig()error{
 info,e:=os.Lstat(w.configPath)
 if e!=nil||!info.Mode().IsRegular()||info.Size()<=0||info.Size()>profile.MaxSize{return errors.New("invalid staged WireGuard config")}
 b,e:=os.ReadFile(w.configPath);if e!=nil{return errors.New("staged config unavailable")}
 defer func(){for i:=range b{b[i]=0}}()
 p,e:=profile.ParseWire(string(b),false);if e!=nil||p.Engine()!="WireGuard"{return errors.New("invalid ordinary WireGuard config")}
 return nil
}
func(w *WireGuard)Start(ctx context.Context,p lifecycle.Profile,g uint64)error{
 if p.Engine!=w.engineName||g==0{return errors.New("invalid WireGuard session")}
 w.mu.Lock();defer w.mu.Unlock()
 if w.service!=nil{return errors.New("service already owned")}
 if e:=ctx.Err();e!=nil{return e}
 if e:=VerifyBinary(w.binary,w.digest);e!=nil{return e}
 if e:=w.validate();e!=nil{return e}
 m,e:=mgr.Connect();if e!=nil{return errors.New("SCM unavailable")}
 // CreateService atomically fails if the reserved name already exists.
 // Never delete or take over a pre-existing service.
 s,e:=m.CreateService(w.serviceName,w.binary,mgr.Config{
  DisplayName:"SecureTunnel "+w.engineName,ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,StartType:mgr.StartManual,ErrorControl:mgr.ErrorNormal,
  Dependencies:[]string{"Nsi","TcpIp"},SidType:windows.SERVICE_SID_TYPE_UNRESTRICTED,
 },w.serviceArgs...)
 if e!=nil{m.Disconnect();return errors.New("WireGuard service creation failed")}
 w.manager=m;w.service=s;w.generation=g;w.stopping=false
 if e=s.Start();e!=nil{return errors.New("WireGuard service start failed")}
 if e=w.wait(ctx,svc.Running);e!=nil{return e}
 w.done=make(chan struct{});done:=w.done
 go func(){
  t:=time.NewTicker(500*time.Millisecond);defer t.Stop()
  for range t.C{
   w.mu.Lock()
   if w.stopping||w.service!=s{close(done);w.mu.Unlock();return}
   st,e:=s.Query();failed:=e!=nil||st.State!=svc.Running
   if failed{close(done);w.mu.Unlock();w.failure(g);return}
   w.mu.Unlock()
  }
 }()
 return nil
}
// Caller holds w.mu. Querying SCM is not a data-path verification.
func(w *WireGuard)wait(ctx context.Context,target svc.State)error{
 t:=time.NewTicker(200*time.Millisecond);defer t.Stop()
 for{
  st,e:=w.service.Query();if e!=nil{return errors.New("WireGuard service query failed")}
  if st.State==target{return nil}
  if target==svc.Running&&st.State==svc.Stopped{return errors.New("WireGuard service stopped during startup")}
  select{case <-ctx.Done():return errors.New("WireGuard service state not confirmed");case <-t.C:}
 }
}
func(w *WireGuard)Verify(ctx context.Context)error{
 w.mu.Lock()
 if w.service==nil||w.stopping{w.mu.Unlock();return errors.New("service not running")}
 s,g:=w.service,w.generation
 st,e:=s.Query();w.mu.Unlock()
 if e!=nil||st.State!=svc.Running{return errors.New("service not running")}
 if e=w.probe(ctx,g);e!=nil{return errors.New("WireGuard data path unverified")}
 w.mu.Lock();defer w.mu.Unlock()
 if w.service!=s||w.stopping{return errors.New("service changed")}
 st,e=s.Query();if e!=nil||st.State!=svc.Running{return errors.New("service not running")}
 return nil
}
func(w *WireGuard)Stop(ctx context.Context)error{
 w.mu.Lock()
 if w.service==nil{w.mu.Unlock();return nil}
 w.stopping=true;done:=w.done
 w.mu.Unlock()
 if done!=nil{select{case <-done:case <-ctx.Done():return errors.New("WireGuard observer did not retire")}}
 w.mu.Lock();defer w.mu.Unlock()
 s:=w.service;if s==nil{return nil}
 // Verify the service configuration still matches our exact owned image.
 c,e:=s.Config();if e!=nil{return errors.New("service identity unverified")}
 args,e:=windows.DecomposeCommandLine(c.BinaryPathName)
 if e!=nil||len(args)!=len(w.serviceArgs)+1||!strings.EqualFold(args[0],w.binary){return errors.New("service ownership mismatch")}
 for i,v:=range w.serviceArgs{if args[i+1]!=v{return errors.New("service ownership mismatch")}}
 st,e:=s.Query();if e!=nil{return errors.New("service state unverified")}
 if st.State!=svc.Stopped{_,_ = s.Control(svc.Stop);if e=w.wait(ctx,svc.Stopped);e!=nil{return e}}
 if e=s.Delete();e!=nil&&e!=windows.ERROR_SERVICE_MARKED_FOR_DELETE{return errors.New("service deletion failed")}
 _=s.Close();_=w.manager.Disconnect();w.service=nil;w.manager=nil;w.done=nil
 return nil
}
var _ lifecycle.Engine=(*WireGuard)(nil)

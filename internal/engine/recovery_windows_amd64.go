//go:build windows && amd64

package engine

import(
 "context"
 "errors"
 "strings"
 "time"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
)

var errRecovery=errors.New("native service ownership or retirement unverified")

// Match the exact trusted executable and argument vector, service type,
// account, start mode and product display name. Reserved name alone is
// insufficient. The staged config must have been validated by its native
// constructor and live in the protected, exclusively owned session root.
func(w *WireGuard)matchesRecoveryConfig(c mgr.Config)bool{
 if c.ServiceType!=windows.SERVICE_WIN32_OWN_PROCESS||c.StartType!=mgr.StartManual||
  c.DisplayName!="SecureTunnel "+w.engineName||!strings.EqualFold(c.ServiceStartName,"LocalSystem"){return false}
 args,e:=windows.DecomposeCommandLine(c.BinaryPathName)
 if e!=nil||len(args)!=len(w.serviceArgs)+1||!strings.EqualFold(args[0],w.binary){return false}
 for i,v:=range w.serviceArgs{if args[i+1]!=v{return false}}
 return true
}

// RetireOrphan is for exclusive startup recovery under a verified guard.
// It never creates or starts a service, never adopts a pre-existing worker
// as connected, and refuses an ambiguous or changed SCM configuration.
// The trusted administrator must serialize SCM/installation operations.
func(w *WireGuard)RetireOrphan(ctx context.Context)error{
 w.mu.Lock();defer w.mu.Unlock()
 if ctx.Err()!=nil||w.service!=nil||w.manager!=nil||w.validate==nil{return errRecovery}
 if e:=w.validate();e!=nil{return errRecovery}
 if e:=VerifyBinary(w.binary,w.digest);e!=nil{return errRecovery}
 m,e:=mgr.Connect();if e!=nil{return errRecovery};defer m.Disconnect()
 s,e:=m.OpenService(w.serviceName)
 if errors.Is(e,windows.ERROR_SERVICE_DOES_NOT_EXIST){return nil}
 if e!=nil{return errRecovery}
 closed:=false;defer func(){if !closed{_ = s.Close()}}()
 c,e:=s.Config();if e!=nil||!w.matchesRecoveryConfig(c){return errRecovery}
 for{
  if ctx.Err()!=nil{return errRecovery}
  st,e:=s.Query();if e!=nil{return errRecovery}
  if st.State==svc.Stopped{break}
  if st.State!=svc.StopPending{_,_=s.Control(svc.Stop)}
  select{case <-ctx.Done():return errRecovery;case <-time.After(200*time.Millisecond):}
 }
 // Revalidate after stopping and before deleting the registration.
 c,e=s.Config();if e!=nil||!w.matchesRecoveryConfig(c){return errRecovery}
 if e=s.Delete();e!=nil&&!errors.Is(e,windows.ERROR_SERVICE_MARKED_FOR_DELETE){return errRecovery}
 if e=s.Close();e!=nil{return errRecovery};closed=true
 return waitNativeServiceAbsent(ctx,m,w.serviceName)
}
func waitNativeServiceAbsent(ctx context.Context,m *mgr.Mgr,name string)error{
 for{
  if ctx.Err()!=nil{return errRecovery}
  s,e:=m.OpenService(name)
  if errors.Is(e,windows.ERROR_SERVICE_DOES_NOT_EXIST){return nil}
  if e==nil{_ = s.Close()}else if !errors.Is(e,windows.ERROR_SERVICE_MARKED_FOR_DELETE){return errRecovery}
  select{case <-ctx.Done():return errRecovery;case <-time.After(200*time.Millisecond):}
 }
}
// NativeServicePresent distinguishes absence from denied or uncertain SCM
// queries. Used before any stale encrypted staging file can be removed.
func NativeServicePresent(name string)(bool,error){
 if name!="SecureTunnelAWG"&&name!=wgServiceName{return false,errRecovery}
 m,e:=mgr.Connect();if e!=nil{return false,errRecovery};defer m.Disconnect()
 s,e:=m.OpenService(name)
 if errors.Is(e,windows.ERROR_SERVICE_DOES_NOT_EXIST){return false,nil}
 if e!=nil{return false,errRecovery}
 _=s.Close();return true,nil
}
